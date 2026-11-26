from correlation.risk_scoring import calculate_risk


def test_high_entropy_non_pe_does_not_create_pe_correlation():
    result = calculate_risk({
        "entropy": 7.8,
        "pe": None,
        "iocs": {},
    })

    names = [item["name"] for item in result["correlations"]]

    assert "high_entropy_pe" not in names
    assert any(item["indicator"] == "high_file_entropy"
               for item in result["findings"])


def test_high_entropy_pe_keeps_pe_correlation():
    result = calculate_risk({
        "entropy": 7.8,
        "pe": {"architecture": "x64"},
        "iocs": {},
    })

    names = [item["name"] for item in result["correlations"]]

    assert "high_entropy_pe" in names
