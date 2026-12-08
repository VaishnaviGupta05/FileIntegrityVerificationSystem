
from pathlib import Path

from core.scanner import scan_directory


def test_directory_scanning(tmp_path):

    (tmp_path / "file1.txt").write_text(
        "Original file",
        encoding="utf-8"
    )

    (tmp_path / "file2.txt").write_text(
        "Second file",
        encoding="utf-8"
    )

    subfolder = tmp_path / "documents"
    subfolder.mkdir()

    (subfolder / "file3.txt").write_text(
        "Nested file",
        encoding="utf-8"
    )

    results, errors = scan_directory(tmp_path)

    assert len(results) == 3
    assert len(errors) == 0

    assert "file1.txt" in results
    assert "file2.txt" in results
    assert "documents/file3.txt" in results
