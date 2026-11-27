"""Offline Phase 5 credential readiness checks. Output contains status labels only."""

import argparse
import re
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import dotenv_values


def validate_credentials(root: Path, credential_file: Path | None = None) -> dict[str, str]:
    current = dotenv_values(root / ".env", interpolate=False)
    release = dotenv_values(credential_file or root / ".env.phase5.local", interpolate=False)
    database = release.get("DATABASE_URL") or ""
    try:
        url = urlsplit(database)
        database_ready = (
            release.get("NEON_PASSWORD_ROTATED") == "true"
            and url.scheme == "postgresql+psycopg"
            and bool(url.hostname and url.hostname.endswith(".neon.tech") and url.username and url.password)
            and url.path == "/malware_analysis"
            and [part for part in url.query.split("&") if part.startswith("sslmode=")] == ["sslmode=verify-full"]
        )
    except ValueError:
        database_ready = False
    return {
        "Neon": "configured locally" if database_ready else "replacement and TLS settings required",
        "Hybrid Analysis": "configured locally" if (
            release.get("HYBRID_ANALYSIS_KEY_ROTATED") == "true" and release.get("HYBRID_ANALYSIS_API_KEY")
        ) else "replacement required",
        "Gemini": "key present" if release.get("GEMINI_API_KEY") or current.get("GEMINI_API_KEY") else "key required",
        "VirusTotal": "key present" if current.get("VIRUSTOTAL_API_KEY") else "existing local key required",
        "Hosted demo": "token present" if re.fullmatch(r"[A-Za-z0-9_-]{32,128}", release.get("CLOUD_ACCESS_TOKEN") or "")
        else "random token required",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--credential-file", type=Path, help="Path to a private file outside a synced checkout.")
    arguments = parser.parse_args()
    for service, state in validate_credentials(Path.cwd(), arguments.credential_file).items():
        print(service + " - " + state)


if __name__ == "__main__":
    main()
