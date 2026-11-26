from backend.app.services import static_analyzer


def test_extract_strings_preserves_a_string_crossing_chunk_boundary(
    tmp_path,
    monkeypatch,
):
    monkeypatch.setattr(static_analyzer, "CHUNK_SIZE", 8)

    sample = tmp_path / "boundary.bin"
    sample.write_bytes(b"\x00ABCD" + b"EFGH\x001234")
    assert static_analyzer.extract_strings(sample) == [
        "ABCDEFGH",
        "1234",
    ]


def test_extract_strings_emits_long_printable_run_without_losing_bytes(
    tmp_path,
    monkeypatch,
):
    monkeypatch.setattr(static_analyzer, "CHUNK_SIZE", 32)

    sample = tmp_path / "long-run.bin"
    expected = b"A" * 9000
    sample.write_bytes(expected)

    extracted = static_analyzer.extract_strings(sample)

    assert b"".join(value.encode("ascii") for value in extracted) == expected
    assert all(len(value) <= static_analyzer.STRING_MIN_LENGTH * 1024
               for value in extracted)
