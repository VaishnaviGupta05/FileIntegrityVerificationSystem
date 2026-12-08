
import core.verifier as verifier
import core.baseline as baseline
import core.signatures as signatures
from core.scanner import scan_directory


def prepare_signed_baseline(tmp_path, monkeypatch, lab):
    """Create isolated keys and a signed test baseline."""

    data_dir = tmp_path / "data"
    key_dir = tmp_path / "keys"

    baseline_file = data_dir / "baseline.json"
    private_key_file = key_dir / "private_key.pem"
    public_key_file = data_dir / "public_key.pem"
    signature_file = data_dir / "baseline.sig"

    # Configure baseline module
    monkeypatch.setattr(baseline, "DATA_DIR", data_dir)
    monkeypatch.setattr(baseline, "BASELINE_FILE", baseline_file)

    # Configure signature module
    monkeypatch.setattr(signatures, "DATA_DIR", data_dir)
    monkeypatch.setattr(signatures, "KEY_DIR", key_dir)
    monkeypatch.setattr(signatures, "BASELINE_FILE", baseline_file)
    monkeypatch.setattr(signatures, "PRIVATE_KEY_FILE", private_key_file)
    monkeypatch.setattr(signatures, "PUBLIC_KEY_FILE", public_key_file)
    monkeypatch.setattr(signatures, "SIGNATURE_FILE", signature_file)

    files, errors = scan_directory(lab)
    assert not errors

    baseline.create_baseline(lab, files)

    signatures.generate_key_pair()
    signatures.sign_baseline()


def test_detect_modified_added_and_deleted_files(tmp_path, monkeypatch):

    lab = tmp_path / "LabFiles"
    lab.mkdir()

    original = lab / "report.txt"
    deleted = lab / "old.txt"

    original.write_text("Original content", encoding="utf-8")
    deleted.write_text("This file will be deleted", encoding="utf-8")

    prepare_signed_baseline(tmp_path, monkeypatch, lab)

    original.write_text("Modified content", encoding="utf-8")
    deleted.unlink()

    (lab / "new.txt").write_text("New file", encoding="utf-8")

    result = verifier.verify_integrity(lab)

    statuses = {
        item["file"]: item["status"]
        for item in result["results"]
    }

    assert result["signature_valid"] is True
    assert statuses["report.txt"] == "MODIFIED"
    assert statuses["old.txt"] == "DELETED"
    assert statuses["new.txt"] == "ADDED"

    assert result["summary"]["modified"] == 1
    assert result["summary"]["deleted"] == 1
    assert result["summary"]["added"] == 1


def test_detect_unchanged_file(tmp_path, monkeypatch):

    lab = tmp_path / "LabFiles"
    lab.mkdir()

    (lab / "safe.txt").write_text(
        "Safe content",
        encoding="utf-8"
    )

    prepare_signed_baseline(tmp_path, monkeypatch, lab)

    result = verifier.verify_integrity(lab)

    assert result["signature_valid"] is True
    assert result["summary"]["unchanged"] == 1
    assert result["summary"]["modified"] == 0


def test_block_modified_baseline(tmp_path, monkeypatch):

    lab = tmp_path / "LabFiles"
    lab.mkdir()

    (lab / "safe.txt").write_text(
        "Safe content",
        encoding="utf-8"
    )

    prepare_signed_baseline(tmp_path, monkeypatch, lab)

    # Simulate unauthorized baseline modification.
    with baseline.BASELINE_FILE.open("a", encoding="utf-8") as file:
        file.write(" ")

    import pytest

    with pytest.raises(PermissionError, match="signature is invalid"):
        verifier.verify_integrity(lab)
