from datetime import date, datetime
from uuid import uuid4

from sqlalchemy import Date, DateTime, ForeignKey, Index, Integer, JSON, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.db.session import Base


class InvestigationReport(Base):
    __tablename__ = "investigation_reports"
    __table_args__ = (
        UniqueConstraint("analysis_id", "owner_digest", "fingerprint", name="uq_report_snapshot_owner"),
        Index("ix_investigation_reports_available_at", "available_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    analysis_id: Mapped[str] = mapped_column(ForeignKey("analyses.id", ondelete="CASCADE"))
    owner_digest: Mapped[str] = mapped_column(String(64))
    fingerprint: Mapped[str] = mapped_column(String(64))
    provider: Mapped[str] = mapped_column(String(16))
    model: Mapped[str | None] = mapped_column(String(128))
    status: Mapped[str] = mapped_column(String(16))
    error_code: Mapped[str | None] = mapped_column(String(40))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    available_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    claim_token: Mapped[str | None] = mapped_column(String(36))
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    request_config: Mapped[dict | None] = mapped_column(JSON(none_as_null=True))
    evidence: Mapped[dict] = mapped_column(JSON, deferred=True)
    document: Mapped[dict] = mapped_column(JSON, deferred=True)
    usage: Mapped[dict | None] = mapped_column(JSON(none_as_null=True))


class ReportDailyUsage(Base):
    __tablename__ = "report_daily_usage"

    day: Mapped[date] = mapped_column(Date, primary_key=True)
    requests: Mapped[int] = mapped_column(Integer)
