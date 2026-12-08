
import core.signatures as signatures


def test_signature_valid_and_detects_tampering(tmp_path, monkeypatch):

    monkeypatch.setattr(
        signatures, "KEY_DIR", tmp_path / "keys"
    )
    monkeypatch.setattr(
        signatures, "PRIVATE_KEY_FILE",
        tmp_path / "keys" / "private_key.pem"
    )
    monkeypatch.setattr(
        signatures, "PUBLIC_KEY_FILE",
        tmp_path / "data" / "public_key.pem"
    )
    monkeypatch.setattr(
        signatures, "DATA_DIR", tmp_path / "data"
    )
    monkeypatch.setattr(
        signatures, "BASELINE_FILE",
        tmp_path / "data" / "baseline.json"
    )
    monkeypatch.setattr(
        signatures, "SIGNATURE_FILE",
        tmp_path / "data" / "baseline.sig"
    )

    signatures.DATA_DIR.mkdir(parents=True)

    signatures.BASELINE_FILE.write_text(
        '{"algorithm": "sha256", "files": {}}',
        encoding="utf-8"
    )

    signatures.generate_key_pair()
    signatures.sign_baseline()

    assert signatures.verify_baseline_signature() is True

    # Simulate unauthorized baseline modification.
    signatures.BASELINE_FILE.write_text(
        '{"algorithm": "sha256", "files": {"fake.txt": {}}}',
        encoding="utf-8"
    )

    assert signatures.verify_baseline_signature() is False
