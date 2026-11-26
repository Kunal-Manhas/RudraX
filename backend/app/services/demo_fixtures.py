"""Public, harmless inputs for the closed demonstration workspace."""

from hashlib import sha256


FIXTURES = (
    {"id": "workstation", "name": "workstation-notes.txt",
     "text": "Harmless workstation investigation fixture\nhttps://example.test/check-in\n192.0.2.42\n"},
    {"id": "gateway", "name": "gateway-notes.txt",
     "text": "Harmless gateway investigation fixture\nhttps://example.test/check-in\n192.0.2.42\n198.51.100.8\n"},
)

FIXTURE_NAMES = {sha256(item["text"].encode()).hexdigest(): item["name"] for item in FIXTURES}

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
