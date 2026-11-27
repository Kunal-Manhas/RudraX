from __future__ import annotations

from base64 import b64decode, b64encode
from binascii import Error
import hashlib
import json
import math
import re
from pathlib import Path

from pefile import PEFormatError

from backend.app.services.ioc_extractor import extract_iocs
from backend.app.services.pe_analyzer import analyze_pe


CHUNK_SIZE = 1024 * 1024
STRING_MIN_LENGTH = 4


def calculate_entropy(path: Path) -> float:
    counts = [0] * 256
    total = 0

    with path.open("rb") as file:
        while chunk := file.read(CHUNK_SIZE):
            total += len(chunk)

            for byte in chunk:
                counts[byte] += 1

    if total == 0:
        return 0.0

    entropy = 0.0

    for count in counts:
        if count:
            probability = count / total
            entropy -= probability * math.log2(probability)

    return round(entropy, 4)


def extract_strings(path: Path, *, byte_budget: int | None = None) -> list[str]:
    """
    Extract printable ASCII strings from a file.

    The file is processed in chunks. The final printable run is retained
    for the next chunk so strings spanning chunk boundaries are not
    emitted twice. Very long printable runs are emitted in bounded pieces.
    """

    strings: list[str] = []
    buffer = b""
    max_buffer_size = STRING_MIN_LENGTH * 1024

    def emit(run: bytes) -> bool:
        nonlocal byte_budget
        if byte_budget is not None:
            run = run[:byte_budget]
            byte_budget -= len(run)
        if len(run) >= STRING_MIN_LENGTH:
            strings.append(run.decode("ascii"))
        return byte_budget == 0

    with path.open("rb") as file:
        while chunk := file.read(CHUNK_SIZE):
            data = buffer + chunk
            buffer = b""

            for match in re.finditer(rb"[ -~]+", data):
                run = match.group(0)

                # A printable run ending at the end of this chunk may
                # continue in the next chunk, so keep it pending.
                if match.end() == len(data):
                    buffer = run
                    break

                if len(run) >= STRING_MIN_LENGTH:
                    if emit(run):
                        return strings

            # Bound retained carry-over without losing bytes. A very
            # long printable run is emitted in consecutive segments.
            while len(buffer) > max_buffer_size:
                segment = buffer[:max_buffer_size]
                if emit(segment):
                    return strings
                buffer = buffer[max_buffer_size:]

    # The final pending run is complete at EOF.
    if len(buffer) >= STRING_MIN_LENGTH:
        emit(buffer)

    return strings


def calculate_hashes(path: Path) -> dict[str, str]:
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()

    with path.open("rb") as file:
        while chunk := file.read(CHUNK_SIZE):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)

    return {
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
    }


def count_base64_strings(strings: list[str]) -> int:
    count = 0
    for value in strings:
        if not (24 <= len(value) <= 256 and value.endswith("=")):
            continue
        try:
            decoded = b64decode(value, validate=True)
        except Error:
            continue
        if len(decoded) >= 16 and all(32 <= byte <= 126 for byte in decoded) and b64encode(decoded).decode() == value:
            count += 1
    return count


def is_pe_file(path: Path) -> bool:
    """
    Safely determine whether a file is a PE executable.
    """

    file_size = path.stat().st_size

    if file_size < 64:
        return False

    with path.open("rb") as file:
        header = file.read(64)

    if header[:2] != b"MZ":
        return False

    pe_offset = int.from_bytes(
        header[0x3C:0x40],
        byteorder="little",
    )

    # PE header must fit inside the file.
    if pe_offset < 64 or pe_offset + 4 > file_size:
        return False

    with path.open("rb") as file:
        file.seek(pe_offset)
        signature = file.read(4)

    return signature == b"PE\x00\x00"


def analyze_file(
    path: str,
    original_filename: str,
    file_type: str | None,
    mime_type: str | None,
    *,
    string_budget: int | None = None,
) -> dict:
    sample_path = Path(path)

    if not sample_path.exists():
        raise FileNotFoundError(
            f"Sample file does not exist: {sample_path}"
        )

    if not sample_path.is_file():
        raise ValueError(
            f"Sample path is not a regular file: {sample_path}"
        )

    stat = sample_path.stat()

    hashes = calculate_hashes(sample_path)

    strings = extract_strings(sample_path, byte_budget=string_budget)

    entropy = calculate_entropy(sample_path)

    iocs = extract_iocs(strings)

    pe_result = None
    pe_status = "not_applicable"
    if is_pe_file(sample_path):
        try:
            pe_result = analyze_pe(str(sample_path))
            pe_status = "parsed"
        except (PEFormatError, ValueError, IndexError):
            pe_status = "malformed"
    elif file_type == "PE":
        pe_status = "malformed"

    return {
        "filename": original_filename,
        "size": stat.st_size,
        "file_type": file_type,
        "mime_type": mime_type,
        "hashes": hashes,
        "entropy": entropy,
        "strings": {
            "count": len(strings),
            "values": strings,
            "base64_candidates": count_base64_strings(strings),
            **({"byte_budget": string_budget} if string_budget is not None else {}),
        },
        "iocs": iocs,
        "pe": pe_result,
        "pe_status": pe_status,
    }


def save_result(
    result: dict,
    output_path: str,
) -> None:
    destination = Path(output_path)

    destination.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with destination.open(
        "w",
        encoding="utf-8",
    ) as file:
        json.dump(
            result,
            file,
            indent=2,
        )
