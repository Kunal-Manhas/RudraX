"""Dispatch the durable external workflow to the configured sandbox."""

from backend.app.core.config import settings
from backend.app.services import hybrid_analysis, triage, triage_evidence
from backend.app.services.providers import DynamicAnalysisProvider, ProviderError


class DynamicAdapter(DynamicAnalysisProvider):
    def __init__(self, provider: str):
        self.provider = provider

    @property
    def consent(self) -> str:
        return hybrid_analysis.PUBLIC_CONSENT if self.provider == "hybrid_analysis" else triage.PUBLIC_CONSENT

    @property
    def approved_hashes(self) -> list[str]:
        return (settings.hybrid_analysis_approved_sha256 if self.provider == "hybrid_analysis"
                else settings.triage_approved_sha256)

    @property
    def timeout(self) -> int:
        return (settings.hybrid_analysis_timeout_seconds if self.provider == "hybrid_analysis"
                else settings.triage_timeout_seconds)

    def configured(self) -> bool:
        if self.provider == "hybrid_analysis":
            return bool(settings.profile == "cloud" and settings.dynamic_provider == self.provider
                        and settings.hybrid_analysis_submission_approved)
        return triage.triage_available()

    def availability(self) -> str:
        if self.provider == "hybrid_analysis":
            return hybrid_analysis.availability()
        return "available" if self.configured() else "unavailable"

    def fixture_approved(self, payload: bytes, digest: str) -> bool:
        checker = hybrid_analysis.fixture_approved if self.provider == "hybrid_analysis" else triage.fixture_approved
        return checker(payload, digest)

    def submit(self, payload: bytes, digest: str) -> str:
        if self.provider == "hybrid_analysis":
            return hybrid_analysis.submit_fixture(payload, digest)
        return triage.submit_fixture(payload, digest, consent=True)

    def retrieve(self, task_id: str, digest: str) -> dict | None:
        if self.provider == "hybrid_analysis":
            return hybrid_analysis.retrieve(task_id, digest)
        summary, task, report = triage.get_task_report(task_id, digest)
        return None if report is None else triage_evidence.normalize_report(task_id, digest, summary, task, report)


def dynamic_adapter(provider: str) -> DynamicAdapter:
    if provider not in {"triage", "hybrid_analysis"}:
        raise ProviderError("Unrecognized dynamic provider.", code="unavailable")
    return DynamicAdapter(provider)


def selected_dynamic_adapter() -> DynamicAdapter | None:
    if settings.profile == "cloud" and settings.dynamic_provider in {"triage", "hybrid_analysis"}:
        return dynamic_adapter(settings.dynamic_provider)
    return None
