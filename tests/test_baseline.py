
import pytest

from pathlib import Path

import core.baseline as baseline


def test_create_and_load_baseline(tmp_path, monkeypatch):

    # Use temporary storage for testing
    data_dir = tmp_path / "data"
    baseline_file = data_dir / "baseline.json"

    monkeypatch.setattr(
        baseline,
        "DATA_DIR",
        data_dir
    )

    monkeypatch.setattr(
        baseline,
        "BASELINE_FILE",
        baseline_file
    )

    # Create a sample monitored directory
    lab = tmp_path / "LabFiles"
    lab.mkdir()

    files = {
        "report.txt": {
            "hash": "a" * 64,
            "size": 100,
            "modified_ns": 123456
        }
    }

    # Create baseline
    created = baseline.create_baseline(
        lab,
        files,
        "sha256"
    )

    assert baseline_file.exists()
    assert created["algorithm"] == "sha256"

    # Load baseline
    loaded = baseline.load_baseline()

    assert loaded["root"] == str(lab.resolve())
    assert loaded["files"]["report.txt"]["hash"] == "a" * 64


def test_prevent_accidental_overwrite(tmp_path, monkeypatch):

    data_dir = tmp_path / "data"
    baseline_file = data_dir / "baseline.json"

    monkeypatch.setattr(baseline, "DATA_DIR", data_dir)
    monkeypatch.setattr(baseline, "BASELINE_FILE", baseline_file)

    lab = tmp_path / "LabFiles"
    lab.mkdir()

    files = {
        "report.txt": {
            "hash": "a" * 64,
            "size": 100,
            "modified_ns": 123456
        }
    }

    baseline.create_baseline(lab, files)

    with pytest.raises(FileExistsError):

        baseline.create_baseline(lab, files)


def test_reject_invalid_hash(tmp_path, monkeypatch):

    data_dir = tmp_path / "data"
    baseline_file = data_dir / "baseline.json"

    monkeypatch.setattr(baseline, "DATA_DIR", data_dir)
    monkeypatch.setattr(baseline, "BASELINE_FILE", baseline_file)

    lab = tmp_path / "LabFiles"
    lab.mkdir()

    invalid_files = {
        "report.txt": {
            "hash": "invalid",
            "size": 100,
            "modified_ns": 123456
        }
    }

    with pytest.raises(ValueError):

        baseline.create_baseline(
            lab,
            invalid_files
        )
