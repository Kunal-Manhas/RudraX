from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


VERSION = "1.0"
SECTIONS = (
    "Executive summary", "Sample overview", "Static analysis", "Dynamic behavior",
    "Threat intelligence", "Indicators of compromise", "MITRE ATT&CK",
    "Risk assessment", "Mitigation and recommendations", "Analysis limitations",
)


class Recommendation(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    action: Literal["preserve", "review", "monitor", "isolate"]
    evidence_ref: str = Field(pattern=r"^[a-z_]{2,32}$")


class AISelection(BaseModel):
    """Provider chooses and orders facts. All displayed prose comes from the application."""

    model_config = ConfigDict(extra="forbid", strict=True)

    highlights: list[str] = Field(min_length=1, max_length=6)
    recommendations: list[Recommendation] = Field(min_length=1, max_length=4)


class ReportSection(BaseModel):
    title: str
    lines: list[str]
    evidence_refs: list[str]


class ReportDocument(BaseModel):
    schema_version: Literal["1.0"]
    source: Literal["deterministic", "ai_assisted"]
    provider: str | None
    model: str | None
    generated_at: str
    analysis_timestamp: str
    sections: list[ReportSection] = Field(min_length=len(SECTIONS), max_length=len(SECTIONS))
