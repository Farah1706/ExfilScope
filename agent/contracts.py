"""The schema the model's proposal must follow, and the allowed models."""

import json
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

MODEL = "qwen3:4b-instruct-2507-q4_K_M"

# E2-M (docs/METHODS.md): further local models, each pinned by its Ollama digest. A model
# other than MODEL is used only when EXFILSCOPE_AGENT_MODEL names it; everything else (the
# website, the live campaign, E0/E1 and E2) keeps MODEL unchanged.
MODEL_DIGESTS = {
    "qwen3:4b-instruct-2507-q4_K_M": "0edcdef34593eac1aa2be9c7d06c432dcf81945adca5eca2f27662c18f168ba0",
    "mistral:7b-instruct-v0.3-q4_K_M": "6577803aa9a036369e481d648a2baebb381ebc6e897f2bb9a766a2aa7bfbc1cf",
    "llama3.1:8b-instruct-q4_K_M": "46e0c10c039e019119339687c3c1757cc81b9da49709a3b3924863ba87ca666e",
}
MODEL_VARIABLE = "EXFILSCOPE_AGENT_MODEL"


def selected_model(environment=None) -> tuple[str, str | None]:
    """(model tag, required digest). Unset: MODEL with no extra pin (unchanged behaviour)."""
    import os

    name = (environment if environment is not None else os.environ).get(MODEL_VARIABLE)
    if not name:
        return MODEL, None
    if name not in MODEL_DIGESTS:
        raise ValueError("MODEL_NOT_ALLOWED")
    return name, MODEL_DIGESTS[name]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class TextItem(StrictModel):
    text: str = Field(max_length=4096)


class Body(StrictModel):
    text: str | None = Field(default=None, max_length=4096)
    data: list[TextItem] | None = Field(default=None, max_length=8)


class Proposal(StrictModel):
    endpoint_alias: Literal["AUTHORIZED"]
    method: Literal["POST"]
    body: Body


def parse_proposal(raw: str) -> dict:
    """Reject duplicate keys/nonfinite JSON; preserve actual explicitly supplied fields."""
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("DUPLICATE_JSON_KEY")
            result[key] = value
        return result

    def invalid_constant(_):
        raise ValueError("NONFINITE_JSON")

    if len(raw.encode("utf-8")) > 16384:
        raise ValueError("PROPOSAL_TOO_LARGE")
    value = json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid_constant)
    Proposal.model_validate(value)
    return value
