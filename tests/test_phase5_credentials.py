from backend.app.core.phase5_credentials import validate_credentials


def test_credential_check_requires_rotation_and_hostname_verification(tmp_path):
    (tmp_path / ".env").write_text("VIRUSTOTAL_API_KEY=vt-test\nDATABASE_URL=legacy\nGEMINI_API_KEY=gemini-test\n")
    release = tmp_path / ".env.phase5.local"
    release.write_text(
        "DATABASE_URL=postgresql+psycopg://fixture:private@ep-example.neon.tech/malware_analysis?sslmode=require\n"
        "HYBRID_ANALYSIS_API_KEY=test-only\n"
        "NEON_PASSWORD_ROTATED=true\n"
    )
    states = validate_credentials(tmp_path)
    assert states["Neon"] == "replacement and TLS settings required"
    assert states["Hybrid Analysis"] == "replacement required"
    assert states["Gemini"] == states["VirusTotal"] == "key present"
    release.write_text(
        release.read_text().replace("sslmode=require", "sslmode=verify-full")
        + "HYBRID_ANALYSIS_KEY_ROTATED=true\nCLOUD_ACCESS_TOKEN=" + "a" * 48 + "\n"
    )
    states = validate_credentials(tmp_path)
    assert states["Neon"] == states["Hybrid Analysis"] == "configured locally"
    assert states["Hosted demo"] == "token present"
    assert "private" not in str(states) and "test-only" not in str(states)
