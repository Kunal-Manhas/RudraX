
from datetime import datetime
from uuid import uuid4

from sqlalchemy import (
    DateTime,
    ForeignKey,
    Index,
    JSON,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.db.session import Base


class IOC(Base):
    __tablename__ = "iocs"

    __table_args__ = (
        UniqueConstraint(
            "analysis_id",
            "ioc_type",
            "normalized_value",
            name="uq_ioc_analysis_type_value",
        ),
        Index("ix_iocs_analysis_id", "analysis_id"),
        Index("ix_iocs_ioc_type", "ioc_type"),
    )

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid4()),
    )

    analysis_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("analyses.id", ondelete="CASCADE"),
        nullable=False,
    )

    ioc_type: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
    )

    value: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    normalized_value: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    enrichment_status: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="pending",
    )

    enrichment_source: Mapped[str | None] = mapped_column(
        String(50),
        nullable=True,
    )

    enrichment_data: Mapped[dict | None] = mapped_column(
        JSON,
        nullable=True,
    )

    last_enriched_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )
