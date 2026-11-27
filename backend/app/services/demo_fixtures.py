"""Public, harmless inputs for the closed demonstration workspace."""

from hashlib import sha256
import json
from pathlib import Path


FIXTURES = (
    {"id": "workstation", "name": "workstation-notes.txt",
     "text": "Harmless workstation investigation fixture\nhttps://example.test/check-in\n192.0.2.42\n"},
    {"id": "gateway", "name": "gateway-notes.txt",
     "text": "Harmless gateway investigation fixture\nhttps://example.test/check-in\n192.0.2.42\n198.51.100.8\n"},
)

FIXTURE_NAMES = {sha256(item["text"].encode()).hexdigest(): item["name"] for item in FIXTURES}

LIBRARY_ROOT = Path(__file__).resolve().parents[1] / "demo_library"
LIBRARY_FIXTURES = json.loads((LIBRARY_ROOT / "manifest.json").read_text(encoding="utf-8"))
LIBRARY_HASHES = {item["sha256"]: item for item in LIBRARY_FIXTURES}
LIBRARY_IDS = {item["id"]: item for item in LIBRARY_FIXTURES}


def fixture_catalog(max_size: int) -> list[dict]:
    originals = [
        {**item, "sha256": sha256(item["text"].encode()).hexdigest(), "size": len(item["text"].encode()),
         "group": "incident", "format": "Text", "description": "Original harmless notes with shared example IOCs.",
         "capabilities": ["IOC correlation", "Prepared synthetic behavior"]}
        for item in FIXTURES
    ]
    return [item for item in (*originals, *LIBRARY_FIXTURES) if item["size"] <= max_size]


def fixture_download(fixture_id: str, max_size: int) -> tuple[str, bytes] | None:
    item = LIBRARY_IDS.get(fixture_id)
    if not item or item["size"] > max_size:
        return None
    with (LIBRARY_ROOT / "assets" / item["name"]).open("rb") as file:
        payload = file.read(item["size"] + 1)
    if len(payload) != item["size"] or sha256(payload).hexdigest() != item["sha256"]:
        raise ValueError("Demo library artifact failed its integrity check.")
    return item["name"], payload


DEMO_BEHAVIOR = {
    "execution_mode": "synthetic",
    "execution_type": "synthetic_test",
    "environment": "Demonstration fixture",
    "evidence_verified": False,
    "sample_transferred": False,
    "sample_executed": False,
    "real_malware_execution": False,
    "processes": [{"pid": 100, "name": "demo-reader", "command": "read fixture notes"}],
    "network": [],
    "correlations": [{
        "behavior": "process_file_activity", "severity": "informational",
        "description": "A prepared demonstration process and file event share a fixture origin.",
    }],
}
