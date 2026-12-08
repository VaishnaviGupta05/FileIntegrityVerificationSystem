
import json
import os
import hashlib
from pathlib import Path
from datetime import datetime, timezone


# Project root: parent of the core directory
PROJECT_ROOT = Path(__file__).resolve().parent.parent

DATA_DIR = PROJECT_ROOT / "data"
BASELINE_FILE = DATA_DIR / "baseline.json"


def validate_baseline(data):
    """
    Validate baseline structure and file fingerprints.
    """

    if not isinstance(data, dict):
        raise ValueError("Invalid baseline format")

    if data.get("version") != 1:
        raise ValueError("Unsupported baseline version")

    if data.get("algorithm") not in ("sha256", "sha512"):
        raise ValueError("Invalid hashing algorithm")

    if not isinstance(data.get("root"), str):
        raise ValueError("Invalid monitored directory")

    if not isinstance(data.get("files"), dict):
        raise ValueError("Invalid files section")

    expected_length = (
        64 if data["algorithm"] == "sha256" else 128
    )

    for file_path, details in data["files"].items():

        if not isinstance(file_path, str) or not file_path:
            raise ValueError("Invalid file path in baseline")

        if not isinstance(details, dict):
            raise ValueError(f"Invalid record: {file_path}")

        file_hash = details.get("hash")

        if not isinstance(file_hash, str):
            raise ValueError(f"Missing hash: {file_path}")

        if (
            len(file_hash) != expected_length
            or any(c not in "0123456789abcdef" for c in file_hash)
        ):
            raise ValueError(f"Invalid fingerprint: {file_path}")

        if (
            not isinstance(details.get("size"), int)
            or details["size"] < 0
        ):
            raise ValueError(f"Invalid file size: {file_path}")

    return True


def create_baseline(
    root,
    files,
    algorithm="sha256",
    overwrite=False
):
    """
    Create and persist a trusted reference snapshot.

    Existing baselines are not overwritten unless
    overwrite=True is explicitly supplied.
    """

    if algorithm not in ("sha256", "sha512"):
        raise ValueError("Unsupported hashing algorithm")

    root = Path(root).resolve()

    if not root.is_dir():
        raise NotADirectoryError(root)

    if BASELINE_FILE.exists() and not overwrite:
        raise FileExistsError(
            "Baseline already exists. Explicit overwrite required."
        )

    baseline = {
        "version": 1,
        "project": "FIVS",
        "algorithm": algorithm,
        "root": str(root),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "files": files
    }

    validate_baseline(baseline)

    DATA_DIR.mkdir(parents=True, exist_ok=True)

    temporary_file = BASELINE_FILE.with_name(
        BASELINE_FILE.name + ".tmp"
    )

    try:

        with temporary_file.open(
            "x",
            encoding="utf-8"
        ) as file:

            json.dump(
                baseline,
                file,
                indent=4
            )

            file.flush()
            os.fsync(file.fileno())

        # Atomic replacement of the destination file
        os.replace(temporary_file, BASELINE_FILE)

    finally:

        if temporary_file.exists():
            temporary_file.unlink()

    return baseline


def load_baseline():
    """
    Load and validate the stored baseline.
    """

    if not BASELINE_FILE.exists():
        raise FileNotFoundError(
            "No baseline found. Create a baseline first."
        )

    with BASELINE_FILE.open(
        "r",
        encoding="utf-8"
    ) as file:

        baseline = json.load(file)

    validate_baseline(baseline)

    return baseline


def get_baseline_info():
    """
    Return useful baseline metadata.
    """

    baseline = load_baseline()

    return {
        "root": baseline["root"],
        "algorithm": baseline["algorithm"],
        "created_at": baseline["created_at"],
        "total_files": len(baseline["files"]),
        "baseline_hash": hashlib.sha256(
            json.dumps(
                baseline,
                sort_keys=True
            ).encode("utf-8")
        ).hexdigest()
    }
