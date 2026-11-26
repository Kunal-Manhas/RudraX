
from datetime import datetime, timedelta, timezone
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.db.session import get_db
from backend.app.models.analysis import Analysis
from backend.app.models.ioc import IOC
from backend.app.services.provider_quota import reserve_provider
from backend.app.services.virustotal import (
    VirusTotalError,
    get_ioc_report,
    normalize_ioc_report,
)


router = APIRouter(
    prefix="/analyses",
    tags=["IOCs"],
)

# Reuse a successful enrichment result for 24 hours.
ENRICHMENT_CACHE_TTL = timedelta(hours=24)

# These are the IOC types currently supported by the extractor
# and the VirusTotal service.
SUPPORTED_ENRICHMENT_TYPES = {
    "urls",
    "ips",
    "domains",
}


def get_completed_static_analysis(
    analysis_id: UUID,
    db: Session,
) -> Analysis:
    analysis = db.scalar(
        select(Analysis).where(
            Analysis.id == str(analysis_id)
        )
    )

    if analysis is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Analysis not found.",
        )

    if analysis.analysis_type != "static":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="IOC enrichment is currently available only for static analyses.",
        )

    if analysis.status != "completed":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Analysis must be completed before accessing its IOCs.",
        )

    return analysis


def serialize_ioc(ioc: IOC) -> dict:
    return {
        "id": ioc.id,
        "analysis_id": ioc.analysis_id,
        "ioc_type": ioc.ioc_type,
        "value": ioc.value,
        "enrichment_status": ioc.enrichment_status,
        "enrichment_source": ioc.enrichment_source,
        "enrichment_data": ioc.enrichment_data,
        "last_enriched_at": ioc.last_enriched_at,
        "created_at": ioc.created_at,
        "updated_at": ioc.updated_at,
        "enrichment_supported": (
            ioc.ioc_type in SUPPORTED_ENRICHMENT_TYPES
        ),
    }


@router.get("/{analysis_id}/iocs")
def list_analysis_iocs(
    analysis_id: UUID,
    db: Session = Depends(get_db),
):
    """
    List indicators extracted during static analysis.

    This endpoint never contacts VirusTotal.
    """

    analysis = get_completed_static_analysis(
        analysis_id=analysis_id,
        db=db,
    )

    iocs = db.scalars(
        select(IOC)
        .where(IOC.analysis_id == analysis.id)
        .order_by(IOC.created_at.asc())
    ).all()

    return {
        "analysis_id": analysis.id,
        "analysis_status": analysis.status,
        "total": len(iocs),
        "supported_enrichment_types": sorted(
            SUPPORTED_ENRICHMENT_TYPES
        ),
        "iocs": [
            serialize_ioc(ioc)
            for ioc in iocs
        ],
    }


@router.post(
    "/{analysis_id}/iocs/{ioc_id}/enrich",
    status_code=status.HTTP_200_OK,
)
def enrich_analysis_ioc(
    analysis_id: UUID,
    ioc_id: UUID,
    db: Session = Depends(get_db),
):
    """
    Explicitly request a VirusTotal lookup for one IOC.

    GET requests never trigger enrichment.
    Successful results are cached for 24 hours.
    """

    analysis = get_completed_static_analysis(
        analysis_id=analysis_id,
        db=db,
    )

    ioc = db.scalar(
        select(IOC).where(
            IOC.id == str(ioc_id),
            IOC.analysis_id == analysis.id,
        )
    )

    if ioc is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="IOC not found for this analysis.",
        )

    if ioc.ioc_type not in SUPPORTED_ENRICHMENT_TYPES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "message": "This IOC type is not supported for VirusTotal enrichment.",
                "ioc_type": ioc.ioc_type,
                "supported_types": sorted(
                    SUPPORTED_ENRICHMENT_TYPES
                ),
            },
        )

    now = datetime.now(timezone.utc)

    # Return a recent successful result without consuming
    # another VirusTotal API request.
    if (
        ioc.enrichment_status == "completed"
        and ioc.enrichment_data is not None
        and ioc.last_enriched_at is not None
    ):
        last_enriched = ioc.last_enriched_at

        # Handle a naive timestamp defensively if one exists.
        if last_enriched.tzinfo is None:
            last_enriched = last_enriched.replace(
                tzinfo=timezone.utc
            )

        if now - last_enriched < ENRICHMENT_CACHE_TTL:
            return {
                "message": "Returning cached enrichment result.",
                "cached": True,
                "ioc": serialize_ioc(ioc),
            }

    # Record that enrichment has started before making
    # the external request.
    if not reserve_provider(db, "virustotal"):
        raise HTTPException(429, "VirusTotal request quota reached.")
    ioc.enrichment_status = "enriching"
    db.commit()

    try:
        raw_report = get_ioc_report(
            ioc.ioc_type,
            ioc.value,
        )

        normalized_report = normalize_ioc_report(
            ioc.ioc_type,
            ioc.value,
            raw_report,
        )

    except ValueError as exc:
        ioc.enrichment_status = "failed"
        db.commit()

        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    except VirusTotalError as exc:
        ioc.enrichment_status = "failed"
        db.commit()
        response_status = {"rate_limited": 429, "unavailable": 503, "timeout": 504}
        raise HTTPException(
            status_code=response_status.get(exc.code, 502),
            detail=str(exc) if exc.code == "failed" else {"message": str(exc), "code": exc.code},
        ) from exc

    except Exception as exc:
        ioc.enrichment_status = "failed"
        db.commit()

        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="IOC enrichment failed unexpectedly.",
        ) from exc

    ioc.enrichment_status = "completed"
    ioc.enrichment_source = "VirusTotal"
    ioc.enrichment_data = normalized_report
    ioc.last_enriched_at = now

    db.commit()
    db.refresh(ioc)

    return {
        "message": "IOC enrichment completed.",
        "cached": False,
        "ioc": serialize_ioc(ioc),
    }
