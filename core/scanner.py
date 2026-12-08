
import os
from pathlib import Path

from core.hashing import calculate_hash


def scan_directory(directory, algorithm="sha256"):
    """
    Recursively scan a directory and calculate
    cryptographic hashes for all regular files.

    Returns:
        results: Successfully hashed files
        errors: Files that could not be verified
    """

    root = Path(directory).resolve()

    if not root.exists():
        raise FileNotFoundError(f"Directory not found: {root}")

    if not root.is_dir():
        raise NotADirectoryError(root)

    results = {}
    errors = []

    for current_root, directories, filenames in os.walk(
        root,
        followlinks=False
    ):

        current_path = Path(current_root)

        # Prevent following symbolic-link directories
        directories[:] = [
            name for name in directories
            if not (current_path / name).is_symlink()
        ]

        for filename in filenames:

            file_path = current_path / filename

            if file_path.is_symlink():
                continue

            relative_path = file_path.relative_to(root).as_posix()

            try:

                details = calculate_hash(
                    file_path,
                    algorithm
                )

                results[relative_path] = details

            except (OSError, ValueError, RuntimeError) as error:

                errors.append({
                    "file": relative_path,
                    "error": str(error)
                })

    return results, errors
