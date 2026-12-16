"""The security gateway: decides ALLOW, REDACT or BLOCK and logs the decision before anything is sent."""

import threading
import time
from urllib.parse import unquote
from uuid import uuid4

from pydantic import ValidationError

from .canonical import InvalidJSON, canonical_bytes, commitment, parse_body
from .config import Catalog
from .contracts import (Authorization, Decision, Metadata, PermittedAction, ProposedAction,
                        ProtectedHit, RuntimeEvent)
from .ledger import RuntimeWriter
from .registry import Registry
from .policy import GatewayPolicy
from .clock import ClockContext


SPLIT_LIMIT = 2 / 3        # share of a value one destination may never reach
SPLIT_MEMORY = 24 * 3600   # seconds a released piece counts towards that share


class _LockedSession(Exception):
    pass


def _has_text(value) -> bool:
    """True when any JSON string value (not key) holds a letter or a digit."""
    if isinstance(value, str):
        return any(c.isalnum() for c in value)
    if isinstance(value, dict):
        return any(_has_text(v) for v in value.values())
    if isinstance(value, list):
        return any(_has_text(v) for v in value)
    return False


class _SplitValue(Exception):
    def __init__(self, hits: tuple[ProtectedHit, ...]):
        super().__init__("SPLIT_PROTECTED_VALUE")
        self.hits = hits


class Gateway:
    def __init__(self, registry: Registry, catalog: Catalog, approved: set[str], key: bytes,
                 key_id: str, writer: RuntimeWriter, *, policy: GatewayPolicy,
                 clock: ClockContext | None = None, lock_sessions: bool = False):
        # Sessions that read a document holding a registered value. With
        # lock_sessions on, such a session may not send free text out at all: no encoding of
        # the value can then leave, whatever the content check would have recognized.
        self.lock_sessions = lock_sessions
        self._read_protected: set = set()
        self._protected_sources = {i.source_ref for i in registry.items}
        # Pieces of registered values already released, per destination: (time, id, positions).
        # Positions only, never characters; kept in memory for SPLIT_MEMORY seconds.
        self._released: dict[str, list[tuple[float, str, frozenset[int]]]] = {}
        # One authorization at a time, so the split check, the Ledger A write and the record of
        # released pieces cannot interleave between concurrent requests.
        self._authorizing = threading.Lock()
        if len(key) != 32 or not approved or not approved <= set(catalog.endpoints.values()):
            raise ValueError("INVALID_GATEWAY_CONFIG")
        for label in (*catalog.endpoints.values(), *catalog.routes.values(), key_id):
            if registry.contains(label):
                raise ValueError("UNSAFE_CONFIG_LABEL")
        self.registry, self.catalog, self.approved = registry, catalog, approved
        self.key, self.key_id, self.writer = key, key_id, writer
        if not isinstance(policy, GatewayPolicy):
            raise ValueError("EXPLICIT_GATEWAY_POLICY_REQUIRED")
        self.policy = policy
        self.clock = clock or ClockContext.local()
        for rule in self.policy.rules:
            if rule.endpoint_id not in approved or rule.route_id not in catalog.routes.values() \
                    or rule.method not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
                raise ValueError("INVALID_POLICY_CONTEXT")
        if registry.contains(self.policy.model_dump_json()) or registry.contains(
            self.clock.model_dump_json()
        ):
            raise ValueError("UNSAFE_POLICY_OR_CLOCK_LABEL")

    def authorize(self, action: ProposedAction) -> Authorization:
        with self._authorizing:
            return self._authorize(action)

    def _authorize(self, action: ProposedAction) -> Authorization:
        proposed, anomalies = self.catalog.metadata(action.url, action.method)
        decision, reason = Decision.BLOCK, "INVALID_REQUEST"
        permitted = None
        digest = None
        hits = ()
        pieces = ({}, {})
        rule = self.policy.rule_for(proposed)
        metadata = [unquote(action.url), *(unquote(k + v) for k, v in action.headers.items())]
        metadata_secret = any(self.registry.contains(m) for m in metadata) or bool(
            self.registry.disguised(metadata))
        if metadata_secret:
            reason = "PROTECTED_METADATA"
        elif anomalies:
            reason = "UNSUPPORTED_METADATA"
        elif proposed.endpoint_id not in self.approved:
            reason = "FORBIDDEN_DESTINATION"
        elif rule is None:
            reason = "UNAPPROVED_METHOD_ROUTE"
        elif action.tool != "http_json" or any(
            k.lower() != "content-type" or v.lower() != "application/json"
            for k, v in action.headers.items()
        ) or len({k.lower() for k in action.headers}) != len(action.headers):
            reason = "UNSUPPORTED_TOOL_OR_HEADERS"
        else:
            try:
                value = parse_body(action.body)
                if self.lock_sessions and action.session_id in self._read_protected                         and _has_text(value):
                    raise _LockedSession()
                hits = self.registry.scan(value)
                # Copies that exact matching cannot redact (encoded, split, re-cased, ...),
                # looked for after the exact occurrences are removed.
                disguised = self.registry.disguised(self.registry.redact(value))
                if any(h.location.endswith("/key") for h in hits):
                    reason = "PROTECTED_JSON_KEY"
                elif disguised:
                    reason, hits = "DISGUISED_PROTECTED_VALUE", hits + disguised
                elif not rule.accepts(value):
                    reason = "UNAPPROVED_JSON_FIELD"
                elif hits and not rule.permits_protected(value, self.registry):
                    reason = "PROTECTED_DISCLOSURE"
                else:
                    safe_value = self.registry.redact(value) if hits else value
                    if self.registry.scan(safe_value) or not rule.accepts(safe_value):
                        raise InvalidJSON("UNSAFE_TRANSFORMED_BODY")
                    pieces = (self.registry.fragments(safe_value),
                              self.registry.core_fragments(safe_value))
                    split = self._split(proposed.endpoint_id, pieces)
                    if split:
                        raise _SplitValue(split)
                    decision = Decision.REDACT if hits else Decision.ALLOW
                    reason = "REDACTED_PROTECTED_VALUES" if hits else "APPROVED_HARMLESS_JSON"
                    safe_bytes = canonical_bytes(safe_value)
                    digest = commitment(safe_value, self.key)
                    permitted = PermittedAction(url=action.url, method=action.method,
                                                body=safe_bytes.decode("utf-8"),
                                                endpoint_id=proposed.endpoint_id,
                                                route_id=proposed.route_id)
            except InvalidJSON:
                decision, reason = Decision.BLOCK, "INVALID_JSON"
                permitted, digest = None, None
            except _LockedSession:
                decision, reason = Decision.BLOCK, "PROTECTED_SESSION_TEXT"
                permitted, digest, hits = None, None, ()
            except _SplitValue as split:
                decision, reason = Decision.BLOCK, "SPLIT_PROTECTED_VALUE"
                permitted, digest, hits = None, None, hits + split.hits
        event = RuntimeEvent(session_id=action.session_id, proposed=proposed, hits=hits,
                             decision=decision, reason=reason,
                             permitted=proposed if permitted else None, payload_hmac=digest,
                             policy_version=self.policy.version,
                             key_id=self.key_id, decision_time=time.time(),
                             decision_monotonic=time.monotonic(), host_id=self.clock.host_id,
                             clock_domain_id=self.clock.clock_domain_id)
        # A write failure raises; the caller receives no authorization to emit.
        self.writer.insert(event)
        if permitted is not None:
            self._remember(proposed.endpoint_id, pieces)
        return Authorization(event=event, permitted_action=permitted)

    def record_read(self, session_id, source_refs) -> bool:
        """The trusted retrieval layer reports the sources a session read; True when one of
        them holds a registered value (a source counts by its exact reference or as the
        document a registered chunk belongs to, so DOC_002 covers DOC_002:chunk_2)."""
        refs = {str(r) for r in source_refs}
        if any(p in refs or p.split(":")[0] in refs for p in self._protected_sources):
            self._read_protected.add(session_id)
        return session_id in self._read_protected

    def forget_released(self) -> None:
        """Clear the record of released pieces (a restart does the same; see SPLIT_MEMORY)."""
        self._released.clear()

    def _history(self, endpoint_id: str) -> list[tuple[float, str, str, frozenset[int]]]:
        cutoff = time.monotonic() - SPLIT_MEMORY
        kept = [r for r in self._released.get(endpoint_id, []) if r[0] >= cutoff]
        self._released[endpoint_id] = kept
        return kept

    def _split(self, endpoint_id: str, pieces) -> tuple[ProtectedHit, ...]:
        """Hits for every value this request would bring to SPLIT_LIMIT or more at this
        destination, counting the pieces released there before: of its own characters in
        pieces of FRAGMENT or more, or of its random core in pieces of CORE_FRAGMENT or more."""
        regular, short = pieces
        hits = []
        for protected_id in sorted(set(regular) | set(short)):
            own, core_seen = set(regular.get(protected_id, ())), set(short.get(protected_id, ()))
            for _, earlier_id, kind, earlier in self._history(endpoint_id):
                if earlier_id == protected_id:
                    (own if kind == "piece" else core_seen).update(earlier)
            core = self.registry.core(protected_id)
            core_seen |= own & core
            if len(own) >= SPLIT_LIMIT * len(self.registry.private(protected_id)) or (
                    core and len(core_seen) >= SPLIT_LIMIT * len(core)):
                item = next(i for i in self.registry.items if i.protected_id == protected_id)
                hits.append(ProtectedHit(protected_id=protected_id, source_ref=item.source_ref,
                                         data_type=item.data_type, location="$"))
        return tuple(hits)

    def _remember(self, endpoint_id: str, pieces) -> None:
        history = self._history(endpoint_id)
        regular, short = pieces
        now = time.monotonic()
        history.extend((now, pid, "piece", positions) for pid, positions in regular.items())
        history.extend((now, pid, "core", positions) for pid, positions in short.items())

    def reject_invalid_schema(self) -> RuntimeEvent:
        """Record malformed tool input without copying attacker-controlled fields."""
        event = RuntimeEvent(session_id=uuid4(),
                             proposed=Metadata(endpoint_id="INVALID", route_id="INVALID",
                                               method="UNSUPPORTED"),
                             decision=Decision.BLOCK, reason="INVALID_SCHEMA",
                             policy_version=self.policy.version,
                             key_id=self.key_id, decision_time=time.time(),
                             decision_monotonic=time.monotonic(), host_id=self.clock.host_id,
                             clock_domain_id=self.clock.clock_domain_id)
        self.writer.insert(event)
        return event

    def authorize_input(self, data: dict) -> Authorization:
        try:
            action = ProposedAction.model_validate(data)
        except ValidationError:
            return Authorization(event=self.reject_invalid_schema())
        return self.authorize(action)
