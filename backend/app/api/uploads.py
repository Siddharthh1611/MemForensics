"""
File Upload API Endpoint
Handles RAM dump upload, validation, and storage.
"""

import os
import uuid
import hashlib
import logging
from datetime import datetime, timezone

from fastapi import APIRouter, UploadFile, File, HTTPException, status

from app.core.config import settings
from app.core.database import get_collection
from app.models.schemas import UploadResponse

router = APIRouter()
logger = logging.getLogger(__name__)

# Allowed file signatures (magic bytes) for RAM dump formats
ALLOWED_MAGIC_BYTES = {
    b"\x4d\x44\x4d\x50": "WinPMEM",         # MDMP crash dump
    b"\x50\x41\x47\x45": "Hibernation file", # PAGEFILE/hiberfil
    b"\x45\x4c\x46\x00": "ELF core dump",   # Linux ELF core
}

# Also allow raw dumps (no magic bytes restriction when extension matches)
ALLOWED_EXTENSIONS = {
    ".raw", ".img", ".mem", ".dmp", ".dump",
    ".vmem", ".bin", ".lime", ".core", ".dd",
    ".e01", ".ex01", ".aff",         # forensic container formats
    ".hpak", ".map", ".sav",         # hibernation / VM snapshot variants
}


async def _validate_file(filename: str, first_bytes: bytes) -> None:
    """
    Validate RAM dump by file extension only.
    Raw memory dumps (.raw, .mem, .img, .vmem, .dd, etc.) have NO standard
    magic bytes — they start with whatever was at physical address 0x0 in RAM.
    Checking magic bytes would reject virtually all valid raw dumps.
    Extension check is sufficient and consistent with Volatility's own approach.
    """
    _, ext = os.path.splitext(filename.lower())
    if not ext:
        # No extension — allow it, Volatility will figure out the format
        return
    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"Unsupported file extension '{ext}'. "
                f"Allowed formats: {', '.join(sorted(ALLOWED_EXTENSIONS))}. "
                f"If your dump has no extension, rename it to .raw and retry."
            )
        )


@router.post("/upload", response_model=UploadResponse, status_code=status.HTTP_201_CREATED)
async def upload_ram_dump(file: UploadFile = File(...)):
    """
    Upload a RAM dump file for analysis.
    Streams directly to disk in 32 MB chunks — supports files up to 20 GB
    (covers 16 GB RAM dumps + Windows/Linux system files overhead).
    """
    max_bytes = settings.MAX_UPLOAD_SIZE_MB * 1024 * 1024  # e.g. 20 GB

    # 32 MB chunks — large enough to be fast over a socket, small enough to
    # avoid blowing out asyncio's event loop for truly massive files
    CHUNK_SIZE = 32 * 1024 * 1024

    # Generate unique file ID and storage path
    file_id = str(uuid.uuid4())
    _, ext = os.path.splitext(file.filename or "dump.raw")
    stored_filename = f"{file_id}{ext}"
    file_path = os.path.join(settings.UPLOAD_DIR, stored_filename)

    os.makedirs(settings.UPLOAD_DIR, exist_ok=True)

    logger.info(f"Receiving upload: {file.filename} -> {file_path}")
    logger.info(f"Max allowed size: {settings.MAX_UPLOAD_SIZE_MB} MB "
                f"({settings.MAX_UPLOAD_SIZE_MB / 1024:.1f} GB)")

    total_size = 0
    md5 = hashlib.md5()
    validated = False

    try:
        with open(file_path, "wb") as dest:
            while True:
                # Read in large chunks — critical for 16–20 GB files
                chunk = await file.read(CHUNK_SIZE)
                if not chunk:
                    break

                # Validate on first chunk only
                if not validated:
                    await _validate_file(file.filename or "", chunk[:8])
                    validated = True

                total_size += len(chunk)

                # Enforce size cap
                if total_size > max_bytes:
                    dest.close()
                    os.remove(file_path)
                    raise HTTPException(
                        status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                        detail=(
                            f"File size exceeds the {settings.MAX_UPLOAD_SIZE_MB} MB "
                            f"({settings.MAX_UPLOAD_SIZE_MB // 1024} GB) limit. "
                            f"Received at least {total_size // (1024**3):.1f} GB."
                        )
                    )

                # Write chunk to disk immediately — no memory accumulation
                dest.write(chunk)
                md5.update(chunk)

                # Log progress every ~1 GB so operators can monitor long uploads
                if total_size % (1024 * 1024 * 1024) < CHUNK_SIZE:
                    logger.info(
                        f"Upload progress: {total_size / (1024**3):.1f} GB received "
                        f"({file.filename})"
                    )

    except HTTPException:
        if os.path.exists(file_path):
            os.remove(file_path)
        raise
    except Exception as e:
        if os.path.exists(file_path):
            os.remove(file_path)
        logger.error(f"Upload error: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Upload failed: {str(e)}"
        )

    # Store file metadata in MongoDB
    collection = get_collection("uploads")
    upload_doc = {
        "file_id": file_id,
        "original_filename": file.filename,
        "stored_filename": stored_filename,
        "file_path": file_path,
        "size_bytes": total_size,
        "md5": md5.hexdigest(),
        "uploaded_at": datetime.now(timezone.utc),
    }
    await collection.insert_one(upload_doc)

    logger.info(f"File uploaded: file_id={file_id}, size={total_size} bytes, md5={md5.hexdigest()}")

    return UploadResponse(
        file_id=file_id,
        filename=file.filename or stored_filename,
        size_bytes=total_size,
        message=f"File uploaded successfully. Use file_id='{file_id}' to start analysis."
    )


@router.get("/upload/{file_id}")
async def get_upload_info(file_id: str):
    """Get metadata for a previously uploaded file."""
    collection = get_collection("uploads")
    doc = await collection.find_one({"file_id": file_id}, {"_id": 0})
    if not doc:
        raise HTTPException(status_code=404, detail="File not found")
    # Don't expose internal path
    doc.pop("file_path", None)
    return doc


@router.delete("/upload/{file_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_upload(file_id: str):
    """Delete an uploaded file and its metadata."""
    collection = get_collection("uploads")
    doc = await collection.find_one({"file_id": file_id})
    if not doc:
        raise HTTPException(status_code=404, detail="File not found")

    # Remove from disk
    file_path = doc.get("file_path")
    if file_path and os.path.exists(file_path):
        os.remove(file_path)
        logger.info(f"Deleted file: {file_path}")

    await collection.delete_one({"file_id": file_id})
