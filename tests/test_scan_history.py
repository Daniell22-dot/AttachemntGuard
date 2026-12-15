from core.scan_history import get_recent_scans, record_scan


def test_history_keeps_repeated_hashes(tmp_path):
    db_path = tmp_path / "history.db"

    for name in ("first.txt", "second.txt"):
        record_scan(
            sha256="samehash",
            file_name=name,
            file_path=f"C:/Downloads/{name}",
            verdict="ALLOW",
            detected_mime_type="text/plain",
            size_bytes=10,
            reasons=[],
            scanned_at="2026-12-15T13:00:00Z",
            db_path=db_path,
        )

    rows = get_recent_scans(limit=50, db_path=db_path)
    assert len(rows) == 2
