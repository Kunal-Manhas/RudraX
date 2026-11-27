from backend.app.api.routes import comparisons as comparison_routes
from backend.app.models.analysis import Analysis
from backend.app.models.ioc import IOC
from backend.app.models.sample import Sample


SOURCE_ANALYSIS_ID = "22222222-2222-4222-8222-222222222222"
SOURCE_SAMPLE_ID = "11111111-1111-4111-8111-111111111111"


def _sample(sample_id, filename, sha256):
    return Sample(
        id=sample_id,
        filename=filename,
        size=2048,
        md5=(sha256[:32]),
        sha1=(sha256[:40]),
        sha256=sha256,
        file_type="PE32",
        mime_type="application/x-dosexec",
        storage_path=filename,
    )


def _analysis(analysis_id, sample_id, analysis_type="static", status="completed"):
    return Analysis(
        id=analysis_id,
        sample_id=sample_id,
        analysis_type=analysis_type,
        status=status,
    )


def _ioc(ioc_id, analysis_id, ioc_type, value, normalized=None):
    return IOC(
        id=ioc_id,
        analysis_id=analysis_id,
        ioc_type=ioc_type,
        value=value,
        normalized_value=normalized or value.casefold(),
        enrichment_status="pending",
    )


def test_cross_source_correlation_requires_verified_task_iocs(client, test_db):
    verified_id = "72727272-7272-4272-8272-727272727272"
    summary_id = "73737373-7373-4373-8373-737373737373"
    candidate = "78787878-7878-4878-8878-787878787878"
    candidate_analysis = "79797979-7979-4979-8979-797979797979"
    verified = _analysis(verified_id, SOURCE_SAMPLE_ID, "dynamic")
    verified.execution_mode = "external"
    verified.result_data = {"evidence_verified": True, "coverage": "task_report"}
    summary = _analysis(summary_id, SOURCE_SAMPLE_ID, "dynamic")
    summary.execution_mode = "external"
    summary.result_data = {"evidence_verified": False, "coverage": "summary_only"}
    test_db.add(_sample(candidate, "fixture.exe", "e" * 64))
    test_db.add_all([verified, summary, _analysis(candidate_analysis, candidate)])
    for number, source, value in [
        (1, verified_id, "verified.example.test"), (2, summary_id, "unverified.example.test"),
        (3, candidate_analysis, "verified.example.test"), (4, candidate_analysis, "unverified.example.test"),
    ]:
        test_db.add(_ioc(f"71717171-7171-4171-8171-71717171717{number}", source, "domains", value))
    test_db.commit()
    response = client.get(f"/api/v1/comparisons/samples/{SOURCE_ANALYSIS_ID}/related")
    assert response.status_code == 200
    matches = response.json()["results"][0]["shared_iocs"]
    assert matches == [{"ioc_type": "domains", "value": "verified.example.test"}]


def test_cross_sample_correlation_returns_exact_shared_iocs_and_groups_runs(client, test_db):
    candidate_sample_id = "88888888-8888-4888-8888-888888888888"
    candidate_analysis_id = "99999999-9999-4999-8999-999999999999"
    candidate_repeat_analysis_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    candidate_sha = "d" * 64

    test_db.add(_sample(candidate_sample_id, "related.exe", candidate_sha))
    test_db.add_all([
        _analysis(candidate_analysis_id, candidate_sample_id),
        _analysis(candidate_repeat_analysis_id, candidate_sample_id),
        _ioc("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1", candidate_analysis_id, "domains", "EXAMPLE.TEST", "example.test"),
        _ioc("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2", candidate_analysis_id, "file_paths", "C:\\Windows\\Temp\\test.exe", "c:\\windows\\temp\\test.exe"),
        _ioc("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb3", candidate_repeat_analysis_id, "domains", "example.test"),
    ])
    test_db.commit()

    response = client.get(
        f"/api/v1/comparisons/samples/{SOURCE_ANALYSIS_ID}/related"
    )

    assert response.status_code == 200
    body = response.json()
    assert body["source"]["ioc_count"] == 2
    assert body["total_related_samples"] == 1
    assert body["results"][0]["sample"]["filename"] == "related.exe"
    assert body["results"][0]["shared_ioc_count"] == 2
    assert {item["ioc_type"] for item in body["results"][0]["shared_iocs"]} == {
        "domains", "file_paths"
    }
    assert set(body["results"][0]["matched_analysis_ids"]) == {
        candidate_analysis_id, candidate_repeat_analysis_id
    }
    assert body["scope"]["different_sha256_only"] is True
    assert body["scope"]["virus_total_requested"] is False
    assert body["scope"]["sample_execution_performed"] is False


def test_cross_sample_correlation_excludes_same_sample_dynamic_and_incomplete(client, test_db):
    same_sample_analysis_id = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
    dynamic_sample_id = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
    dynamic_analysis_id = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
    queued_sample_id = "ffffffff-ffff-4fff-8fff-ffffffffffff"
    queued_analysis_id = "12121212-1212-4212-8212-121212121212"

    # Another run of the source sample must not become a cross-sample match.
    test_db.add(_analysis(same_sample_analysis_id, SOURCE_SAMPLE_ID))
    # A different sample with dynamic analysis evidence must be excluded.
    test_db.add(_sample(dynamic_sample_id, "dynamic-only.exe", "e" * 64))
    test_db.add(_analysis(dynamic_analysis_id, dynamic_sample_id, "dynamic", "completed"))
    # An incomplete static analysis must also be excluded.
    test_db.add(_sample(queued_sample_id, "queued.exe", "f" * 64))
    test_db.add(_analysis(queued_analysis_id, queued_sample_id, "static", "queued"))
    test_db.add_all([
        _ioc("13131313-1313-4131-8131-131313131313", same_sample_analysis_id, "domains", "example.test"),
        _ioc("14141414-1414-4141-8141-141414141414", dynamic_analysis_id, "domains", "example.test"),
        _ioc("15151515-1515-4151-8151-151515151515", queued_analysis_id, "domains", "example.test"),
    ])
    test_db.commit()

    response = client.get(
        f"/api/v1/comparisons/samples/{SOURCE_ANALYSIS_ID}/related"
    )

    assert response.status_code == 200
    assert response.json()["results"] == []


def test_cross_sample_correlation_requires_completed_static_source(client, test_db):
    source = test_db.get(Analysis, SOURCE_ANALYSIS_ID)
    source.analysis_type = "dynamic"
    test_db.commit()

    response = client.get(
        f"/api/v1/comparisons/samples/{SOURCE_ANALYSIS_ID}/related"
    )

    assert response.status_code == 400


def test_cross_sample_correlation_rejects_invalid_limit(client):
    response = client.get(
        f"/api/v1/comparisons/samples/{SOURCE_ANALYSIS_ID}/related",
        params={"limit": 101},
    )

    assert response.status_code == 422
