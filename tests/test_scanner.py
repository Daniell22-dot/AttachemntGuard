from pathlib import Path

from core.scanner import scan_file, decide_verdict


def test_safe_txt_returns_allow():
    result = scan_file(Path("tests/fixtures/safe.txt"))
    assert result["verdict"] == "ALLOW"
    assert "Blocked" not in str(result["reasons"])


def test_fake_pdf_exe_returns_block():
    result = scan_file(Path("tests/fixtures/fake-image.jpg.exe"))
    assert result["verdict"] == "BLOCK"


def test_zip_with_exe_returns_quarantine():
    result = scan_file(Path("tests/fixtures/archive-with-exe.zip"))
    # verdict depends on ZIP inspection results
    assert result["verdict"] in ("BLOCK", "QUARANTINE")


def test_corrupt_zip_returns_quarantine():
    result = scan_file(Path("tests/fixtures/corrupt.zip"))
    assert result["verdict"] == "QUARANTINE"


def test_decide_verdict_precedence():
    # BLOCK should override QUARANTINE
    assert decide_verdict("QUARANTINE", "BLOCK") == "BLOCK"
    # QUARANTINE should override WARN
    assert decide_verdict("WARN", "QUARANTINE") == "QUARANTINE"
    # WARN should override ALLOW
    assert decide_verdict("ALLOW", "WARN") == "WARN"
    # ALLOW should stay ALLOW when no higher
    assert decide_verdict("ALLOW", "ALLOW") == "ALLOW"


def test_extension_mismark_flagged():
    result = scan_file(Path("tests/fixtures/fake-image.jpg.exe"))
    # Should detect extension mismatch
    has_mismatch = any("extension does not match" in r for r in result["reasons"])
    assert has_mismatch


def test_scan_result_includes_heuristic_details():
    result = scan_file(Path("tests/fixtures/safe.txt"))

    assert result["deobfuscation"]["byte_length"] > 0
    assert isinstance(result["deobfuscation"]["findings"], list)
    assert "archive_inspection" in result


def test_scan_result_includes_archive_member_details():
    result = scan_file(Path("tests/fixtures/archive-safe.zip"))

    assert result["archive_inspection"]["inspected_members"] >= 0
    assert isinstance(result["archive_inspection"]["findings"], list)


def test_oversized_file_is_quarantined_without_persistence_content_scan(tmp_path):
    oversized = tmp_path / "large.mp4"
    oversized.write_bytes(b"safe content beyond the configured limit")
    policy = {
        "max_file_size_mb": 0,
        "max_archive_depth": 2,
        "max_archive_entries": 1000,
        "max_compression_ratio": 100,
        "allowed_extensions": [".mp4"],
        "blocked_extensions": [],
        "deobfuscation": {"enabled": False},
    }

    result = scan_file(oversized, policy=policy)

    assert result["verdict"] == "QUARANTINE"
    assert result["persistence_scan"]["status"] == "skipped"
    assert not result["persistence_hits"]