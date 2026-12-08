
import hashlib
from pathlib import Path


def calculate_hash(file_path, algorithm="sha256"):
    """
    Calculate SHA-256 or SHA-512 fingerprint
    of a regular file.
    """

    algorithms = {
        "sha256": hashlib.sha256,
        "sha512": hashlib.sha512
    }

    if algorithm not in algorithms:
        raise ValueError("Unsupported hashing algorithm")

    path = Path(file_path)

    if path.is_symlink() or not path.is_file():
        raise ValueError("Invalid regular file")

    before = path.stat()

    hasher = algorithms[algorithm]()

    with path.open("rb") as file:

        while True:
            chunk = file.read(1024 * 1024)

            if not chunk:
                break

            hasher.update(chunk)

    after = path.stat()

    # Check for modifications during hashing
    if (
        before.st_size != after.st_size
        or before.st_mtime_ns != after.st_mtime_ns
        or before.st_ino != after.st_ino
    ):
        raise RuntimeError("File changed during hashing")

    return {
        "hash": hasher.hexdigest(),
        "size": after.st_size,
        "modified_ns": after.st_mtime_ns
    }
