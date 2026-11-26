from sqlalchemy import select

from backend.app.models.ioc import IOC


def persist_extracted_iocs(
    db,
    analysis_id: str,
    extracted_iocs: dict,
) -> int:
    """
    Persist extracted IOCs for an analysis.

    This function only stores indicators.
    It does NOT contact external services.
    """

    if not isinstance(extracted_iocs, dict):
        return 0

    supported_types = {
        "urls",
        "ips",
        "domains",
        "file_paths",
        "registry_keys",
        "commands",
        "emails",
    }

    existing_rows = db.execute(
        select(
            IOC.ioc_type,
            IOC.normalized_value,
        ).where(
            IOC.analysis_id == analysis_id
        )
    ).all()

    existing = {
        (ioc_type, normalized_value)
        for ioc_type, normalized_value in existing_rows
    }

    records = []

    for ioc_type, values in extracted_iocs.items():

        if ioc_type not in supported_types:
            continue

        if not isinstance(values, list):
            continue

        for value in values:

            if not isinstance(value, str):
                continue

            value = value.strip()

            if not value:
                continue

            normalized_value = value.casefold()

            identity = (
                ioc_type,
                normalized_value,
            )

            if identity in existing:
                continue

            records.append(
                IOC(
                    analysis_id=analysis_id,
                    ioc_type=ioc_type,
                    value=value,
                    normalized_value=normalized_value,
                    enrichment_status="pending",
                )
            )

            existing.add(identity)

    if records:
        db.add_all(records)
        db.flush()

    print(
        f"[IOC] Persisted {len(records)} new indicators "
        f"for analysis {analysis_id}"
    )

    return len(records)
