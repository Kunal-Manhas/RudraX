from correlation.report_generator import build_analysis_report


def test_static_report_prefers_database_sample_metadata():
    report = build_analysis_report(
        static_result={
            "filename": "stale-name.bin",
            "size": 10,
            "file_type": "old-type",
            "mime_type": "old/mime",
            "hashes": {
                "md5": "old-md5",
                "sha1": "old-sha1",
                "sha256": "old-sha256",
            },
            "entropy": 6.25,
            "strings": {"count": 0, "values": []},
            "iocs": {},
        },
        risk_result={
            "score": 0,
            "severity": "minimal",
            "findings": [],
            "correlations": [],
            "ioc_counts": {},
        },
        sample_metadata={
            "filename": "database-name.exe",
            "size": 4096,
            "file_type": "PE32",
            "mime_type": "application/x-dosexec",
            "md5": "db-md5",
            "sha1": "db-sha1",
            "sha256": "db-sha256",
        },
    )

    assert report["sample"]["filename"] == "database-name.exe"
    assert report["sample"]["size"] == 4096
    assert report["sample"]["file_type"] == "PE32"
    assert report["sample"]["mime_type"] == "application/x-dosexec"
    assert report["sample"]["entropy"] == 6.25
    assert report["hashes"] == {
        "md5": "db-md5",
        "sha1": "db-sha1",
        "sha256": "db-sha256",
    }
