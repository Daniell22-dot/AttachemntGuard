from pathlib import Path

from core.persistence_service import scan_file_persistence


def test_scans_text_and_binary_indicators_in_one_pass(tmp_path):
    path = tmp_path / "installer.txt"
    path.write_text("schtasks /create /sc onlogon /tr installer.exe", encoding="utf-8")

    hits, skipped = scan_file_persistence(
        path,
        max_bytes=1024,
        size_bytes=path.stat().st_size,
    )

    assert skipped is False
    assert "uses schtasks" in hits
    assert "scheduled task persistence at user logon" in hits


def test_oversized_file_is_skipped_without_reading(monkeypatch, tmp_path):
    path = tmp_path / "large-video.mp4"
    path.write_bytes(b"safe")

    def fail_if_open(*args, **kwargs):
        raise AssertionError("Oversized persistence checks must not read file content")

    monkeypatch.setattr(Path, "open", fail_if_open)

    hits, skipped = scan_file_persistence(path, max_bytes=3, size_bytes=4)

    assert hits == []
    assert skipped is True
