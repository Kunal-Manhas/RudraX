from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, text
from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.models.provider_usage import ProviderUsage


def reserve_provider(db: Session, provider: str, count: int = 1) -> bool:
    now = datetime.now(timezone.utc)
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(:key)"),
                   {"key": 69021805 if provider == "virustotal" else 69021806})
    daily_limits = {"virustotal": settings.virustotal_daily_limit, "triage": settings.triage_daily_limit,
                    "hybrid_analysis": settings.hybrid_analysis_daily_limit}
    limits = {now.strftime("%Y%m%d"): daily_limits[provider]}
    if provider == "virustotal":
        limits[now.strftime("%Y%m%d%H%M")] = settings.virustotal_minute_limit
    counters = {period: db.get(ProviderUsage, (provider, period)) for period in limits}
    if any((counters[period].requests if counters[period] else 0) + count > limit
           for period, limit in limits.items()):
        return False
    db.execute(delete(ProviderUsage).where(
        ProviderUsage.provider == provider,
        ProviderUsage.period < (now - timedelta(days=7)).strftime("%Y%m%d"),
    ))
    for period, counter in counters.items():
        if counter is None:
            db.add(ProviderUsage(provider=provider, period=period, requests=count))
        else:
            counter.requests += count
    return True
