from typing import Protocol

from backend.app.core.config import settings


class ProviderError(Exception):
    def __init__(self, message: str, *, code: str = "failed", retryable: bool = False, retry_after: int | None = None):
        super().__init__(message)
        self.code = code
        self.retryable = retryable
        self.retry_after = retry_after


class StaticAnalysisProvider(Protocol):
    def analyze(self, payload: bytes, metadata: dict) -> dict: ...


class ThreatIntelligenceProvider(Protocol):
    def lookup(self, indicator_type: str, indicator: str) -> dict: ...


class DynamicAnalysisProvider(Protocol):
    provider: str

    def submit(self, payload: bytes, digest: str) -> str: ...
    def retrieve(self, task_id: str, digest: str) -> dict | None: ...


class AIReportProvider(Protocol):
    def generate(self, evidence: dict) -> dict: ...


def provider_availability() -> dict:
    from backend.app.services.dynamic_adapter import selected_dynamic_adapter
    from backend.app.services.ghidra_analyzer import ghidra_availability
    from backend.app.services.lightweight_static import advanced_static_availability
    from backend.app.services.report_ai import provider_configuration

    local = settings.profile == "local"
    adapter = selected_dynamic_adapter()
    availability = adapter.availability() if adapter else "disabled"
    return {
        "static": {"provider": "python", "status": "available"},
        "advanced_static": advanced_static_availability(),
        "threat_intelligence": {
            "provider": settings.threat_intel_provider,
            "status": "available" if (
                settings.threat_intel_provider == "virustotal" and settings.virustotal_api_key
            ) else "unavailable",
        },
        "ghidra": {
            "provider": "ghidra",
            "status": ghidra_availability(),
        },
        "dynamic": {
            "provider": "synthetic" if local else settings.dynamic_provider,
            "status": "available" if local or availability == "available" else "unavailable",
            "evidence": "synthetic" if local else None,
            **({"reason": availability} if adapter and availability != "available" else {}),
        },
        "hybrid_analysis": {"provider": "hybrid_analysis",
                            "status": "available" if adapter and adapter.provider == "hybrid_analysis"
                            and availability == "available" else "unavailable"},
        "ai": {"provider": settings.ai_provider, "status": "available" if provider_configuration() else "unavailable"},
    }
