from uuid import UUID

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.services.cloud_jobs import CloudCapacityError
from backend.app.db.session import get_db
from backend.app.models.sample import Sample
from backend.app.services.sample_service import (
    DuplicateSampleError,
    FileTooLargeError,
    PrivateIntakeUnavailable,
    store_sample,
)


router = APIRouter(
    prefix="/samples",
    tags=["Samples"],
)


@router.post("/upload", status_code=status.HTTP_201_CREATED)
async def upload_sample(
    request: Request,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
):
    try:
        sample = await store_sample(file, db)

    except PrivateIntakeUnavailable as exc:
        raise HTTPException(503, "The isolated private parser is unavailable.") from exc
    except CloudCapacityError as exc:
        raise HTTPException(429, "Cloud demo capacity reached.") from exc

    except FileTooLargeError as exc:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=str(exc),
        ) from exc

    except DuplicateSampleError as exc:
        if settings.profile == "cloud":
            request.app.state.cloud_wake.set()
        existing_sample = exc.sample

        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "message": "Sample already exists.",
                "sample": {
                    "id": str(existing_sample.id),
                    "filename": existing_sample.filename,
                    "size": existing_sample.size,
                    "md5": existing_sample.md5,
                    "sha1": existing_sample.sha1,
                    "sha256": existing_sample.sha256,
                    "mime_type": existing_sample.mime_type,
                    "storage_path": existing_sample.storage_path or None,
                },
            },
        ) from exc

    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    if settings.profile == "cloud":
        request.app.state.cloud_wake.set()

    return {
        "message": "Sample uploaded successfully.",
        "sample": {
            "id": sample.id,
            "filename": sample.filename,
            "size": sample.size,
            "md5": sample.md5,
            "sha1": sample.sha1,
            "sha256": sample.sha256,
            "mime_type": sample.mime_type,
            "storage_path": sample.storage_path or None,
            "created_at": sample.created_at,
        },
    }


@router.get("/{sample_id}")
def get_sample(
    sample_id: UUID,
    db: Session = Depends(get_db),
):
    sample = db.scalar(
        select(Sample).where(Sample.id == str(sample_id))
    )

    if sample is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Sample not found.",
        )

    return {
        "id": sample.id,
        "filename": sample.filename,
        "size": sample.size,
        "md5": sample.md5,
        "sha1": sample.sha1,
        "sha256": sample.sha256,
        "file_type": sample.file_type,
        "mime_type": sample.mime_type,
        "created_at": sample.created_at,
        "updated_at": sample.updated_at,
    }
