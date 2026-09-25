from __future__ import annotations

import hashlib
import json
import math
import re
from pathlib import Path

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


def extract_strings(path: Path) -> list[str]:
    """
    Extract printable ASCII strings from a file.

    The file is processed in chunks instead of loading the entire
    sample into memory at once.
    """

    strings: list[str] = []
    buffer = b""

    with path.open("rb") as file:
        while chunk := file.read(CHUNK_SIZE):
            data = buffer + chunk

            matches = re.findall(
                rb"[ -~]{%d,}" % STRING_MIN_LENGTH,
                data,
            )

            for match in matches:
                try:
                    strings.append(match.decode("ascii"))
                except UnicodeDecodeError:
                    continue

            # Keep the trailing printable bytes in case a string
            # continues into the next chunk.
            trailing = re.search(
                rb"[ -~]+$",
                data,
            )

            if trailing:
                buffer = trailing.group(0)
            else:
                buffer = b""

            # Prevent the buffer from growing indefinitely.
            if len(buffer) > STRING_MIN_LENGTH * 1024:
                buffer = buffer[-STRING_MIN_LENGTH * 1024:]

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

    strings = extract_strings(sample_path)

    entropy = calculate_entropy(sample_path)

    iocs = extract_iocs(strings)

    pe_result = None

    if is_pe_file(sample_path):
        pe_result = analyze_pe(str(sample_path))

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
        },
        "iocs": iocs,
        "pe": pe_result,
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