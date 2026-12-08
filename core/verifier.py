
from pathlib import Path

from core.scanner import scan_directory
from core.baseline import load_baseline
from core.signatures import verify_baseline_signature


def verify_integrity(directory=None):
    """
    Verify baseline authenticity before checking file integrity.
    An invalid or missing signature blocks verification.
    """

    # SECURITY CHECK: Authenticate baseline first.
    signature_valid = verify_baseline_signature()

    if not signature_valid:
        raise PermissionError(
            "SECURITY FAILURE: Baseline signature is invalid. "
            "Integrity verification has been blocked."
        )

    # Load baseline only after signature verification succeeds.
    baseline = load_baseline()

    monitored_root = Path(
        directory if directory else baseline["root"]
    ).resolve()

    baseline_root = Path(baseline["root"]).resolve()

    if monitored_root != baseline_root:
        raise ValueError(
            "Selected directory does not match the baseline directory."
        )

    algorithm = baseline["algorithm"]
    expected_files = baseline["files"]

    current_files, scan_errors = scan_directory(
        monitored_root,
        algorithm
    )

    report = []

    expected_paths = set(expected_files)
    current_paths = set(current_files)

    for file_path in sorted(expected_paths & current_paths):

        old_hash = expected_files[file_path]["hash"]
        new_hash = current_files[file_path]["hash"]

        status = (
            "UNCHANGED" if old_hash == new_hash
            else "MODIFIED"
        )

        report.append({
            "file": file_path,
            "status": status,
            "old_hash": old_hash,
            "current_hash": new_hash
        })

    for file_path in sorted(current_paths - expected_paths):
        report.append({
            "file": file_path,
            "status": "ADDED",
            "old_hash": None,
            "current_hash": current_files[file_path]["hash"]
        })

    for file_path in sorted(expected_paths - current_paths):
        report.append({
            "file": file_path,
            "status": "DELETED",
            "old_hash": expected_files[file_path]["hash"],
            "current_hash": None
        })

    for error in scan_errors:
        report.append({
            "file": error["file"],
            "status": "ERROR",
            "old_hash": None,
            "current_hash": None,
            "error": error["error"]
        })

    summary = {
        "total": len(report),
        "unchanged": sum(r["status"] == "UNCHANGED" for r in report),
        "modified": sum(r["status"] == "MODIFIED" for r in report),
        "added": sum(r["status"] == "ADDED" for r in report),
        "deleted": sum(r["status"] == "DELETED" for r in report),
        "errors": sum(r["status"] == "ERROR" for r in report)
    }

    return {
        "root": str(monitored_root),
        "algorithm": algorithm,
        "signature_valid": True,
        "summary": summary,
        "results": report
    }
