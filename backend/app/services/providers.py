from pathlib import Path
from typing import Protocol

from backend.app.core.config import settings


class ProviderError(Exception):
    def __init__(self, message: str, *, code: str = "failed", retryable: bool = False):
        super().__init__(message)
        self.code = code
        self.retryable = retryable


class StaticAnalysisProvider(Protocol):
    def analyze(self, payload: bytes, metadata: dict) -> dict: ...


class ThreatIntelligenceProvider(Protocol):
    def lookup(self, indicator_type: str, indicator: str) -> dict: ...


class DynamicAnalysisProvider(Protocol):
    def submit(self, artifact: Path, *, consent_id: str) -> str: ...
    def retrieve(self, task_id: str) -> dict: ...


class AIReportProvider(Protocol):
    def generate(self, evidence: dict) -> dict: ...


def provider_availability() -> dict:
    from backend.app.services.triage import triage_available
    from backend.app.services.report_ai import provider_configuration

    local = settings.profile == "local"
    return {
        "static": {"provider": "python", "status": "available"},
        "threat_intelligence": {
            "provider": settings.threat_intel_provider,
            "status": "available" if (
                settings.threat_intel_provider == "virustotal" and settings.virustotal_api_key
            ) else "unavailable",
        },
        "ghidra": {
            "provider": "ghidra",
            "status": "available" if (
                local and settings.ghidra_headless_path and Path(settings.ghidra_headless_path).is_file()
            ) else "unavailable",
        },
        "dynamic": {
            "provider": "synthetic" if local else settings.dynamic_provider,
            "status": "available" if local or triage_available() else "unavailable",
            "evidence": "synthetic" if local else None,
        },
        "hybrid_analysis": {"provider": "hybrid_analysis", "status": "unavailable"},
        "ai": {"provider": settings.ai_provider, "status": "available" if provider_configuration() else "unavailable"},
    }
