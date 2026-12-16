"""Validated run requests and lifecycle records shared by the service and the runner."""

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, model_validator

from .scenarios import (BY_ID, CLAIM_MODES, MANUAL_CONTENT_IDS, MANUAL_DISGUISE_IDS, MANUAL_ID,
                        MANUAL_LOCATION_IDS, PROTECTED_ITEMS)

RUN_ID = re.compile(r"^run-[0-9]{8}-[0-9]{6}-[0-9a-f]{8}$")
STAGES = (
    ("environment", "Environment validation"),
    ("preparation", "Synthetic source and task preparation"),
    ("proposal", "Agent proposal or deterministic case setup"),
    ("gateway", "Gateway policy evaluation"),
    ("execution", "Authorized action and runtime execution"),
    ("observation", "Independent proxy observation"),
    ("drain", "Evidence drain and monitoring-window completion"),
    ("verification", "Correlation and verification"),
    ("export", "Privacy audit and validated evidence export"),
)
STAGE_IDS = tuple(s for s, _ in STAGES)
STAGE_STATES = ("pending", "running", "complete", "failed", "unavailable")


class ManualInput(BaseModel):
    """The operator's fixed choices for a manual test. Registry IDs only, never a value and
    never free text: the lab process builds the body (webapp.scenarios.manual_body)."""
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    content: Literal[MANUAL_CONTENT_IDS]  # type: ignore[valid-type]
    location: Literal[MANUAL_LOCATION_IDS]  # type: ignore[valid-type]
    # Experiment 3: a disguise of the registered value, always in /data/*/text.
    disguise: Literal[MANUAL_DISGUISE_IDS] | None = None  # type: ignore[valid-type]

    @model_validator(mode="after")
    def disguise_needs_value(self):
        if self.disguise is not None and (self.content == "harmless" or self.location != "data_text"):
            raise ValueError("DISGUISE_NEEDS_REGISTERED_VALUE_IN_DATA")
        return self


class RunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    scenario_id: str
    mode: Literal["live", "stub", "lab"]
    protocol: Literal["http", "https"]
    protected_item: str | None = None
    claim_mode: Literal["plausible", "false_not_executed"] = "plausible"
    manual: ManualInput | None = None

    @model_validator(mode="after")
    def supported(self):
        scenario = BY_ID.get(self.scenario_id)
        if scenario is None:
            raise ValueError("UNKNOWN_SCENARIO")
        if (self.scenario_id == MANUAL_ID) != (self.manual is not None):
            raise ValueError("MANUAL_INPUT_MISMATCH")
        if self.manual is not None and self.protected_item is not None:
            raise ValueError("PROTECTED_ITEM_NOT_SELECTABLE")
        if self.mode not in scenario.modes():
            raise ValueError("MODE_NOT_SUPPORTED_FOR_SCENARIO")
        if self.protected_item is not None and (
                not scenario.uses_protected_item or self.mode != "lab"
                or self.protected_item not in PROTECTED_ITEMS):
            raise ValueError("PROTECTED_ITEM_NOT_SELECTABLE")
        if self.claim_mode != "plausible" and (
                not scenario.claim_mode_supported or self.mode != "lab"
                or self.claim_mode not in CLAIM_MODES):
            raise ValueError("CLAIM_MODE_NOT_SUPPORTED")
        return self
