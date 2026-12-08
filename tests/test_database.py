
import database.db as db


def test_save_and_retrieve_scan(tmp_path, monkeypatch):

    monkeypatch.setattr(db, "DATA_DIR", tmp_path)
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "test.db")

    db.initialize_database()

    result = {
        "root": "D:/FIVS_Lab",
        "algorithm": "sha256",
        "summary": {
            "total": 2,
            "unchanged": 1,
            "modified": 1,
            "added": 0,
            "deleted": 0,
            "errors": 0
        },
        "results": [
            {
                "file": "report.txt",
                "status": "MODIFIED",
                "old_hash": "a" * 64,
                "current_hash": "b" * 64
            },
            {
                "file": "notes.txt",
                "status": "UNCHANGED",
                "old_hash": "c" * 64,
                "current_hash": "c" * 64
            }
        ]
    }

    scan_id = db.save_scan_result(result)

    history = db.get_scan_history()
    events = db.get_scan_events(scan_id)

    assert len(history) == 1
    assert history[0]["modified"] == 1
    assert len(events) == 2
    assert events[0]["status"] == "MODIFIED"
