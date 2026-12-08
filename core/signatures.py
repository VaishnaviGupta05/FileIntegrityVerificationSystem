
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"

# Private key is deliberately outside the monitored project directory.
KEY_DIR = Path(r"D:\FIVS_Keys")
PRIVATE_KEY_FILE = KEY_DIR / "private_key.pem"

# Public key and signature are stored alongside the baseline.
PUBLIC_KEY_FILE = DATA_DIR / "public_key.pem"
BASELINE_FILE = DATA_DIR / "baseline.json"
SIGNATURE_FILE = DATA_DIR / "baseline.sig"


def generate_key_pair():
    """Generate an Ed25519 key pair without overwriting existing keys."""

    if PRIVATE_KEY_FILE.exists() or PUBLIC_KEY_FILE.exists():
        raise FileExistsError(
            "A key already exists. Refusing to replace the existing key pair."
        )

    KEY_DIR.mkdir(parents=True, exist_ok=True)
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )

    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    # Exclusive creation prevents accidental overwriting.
    with PRIVATE_KEY_FILE.open("xb") as file:
        file.write(private_bytes)

    with PUBLIC_KEY_FILE.open("xb") as file:
        file.write(public_bytes)

    return {
        "private_key": str(PRIVATE_KEY_FILE),
        "public_key": str(PUBLIC_KEY_FILE)
    }


def sign_baseline():
    """Sign the exact bytes of the baseline file."""

    if not PRIVATE_KEY_FILE.exists():
        raise FileNotFoundError("Private key not found. Generate keys first.")

    if not BASELINE_FILE.exists():
        raise FileNotFoundError("Baseline file not found.")

    private_key = serialization.load_pem_private_key(
        PRIVATE_KEY_FILE.read_bytes(),
        password=None
    )

    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError("Invalid Ed25519 private key.")

    baseline_bytes = BASELINE_FILE.read_bytes()
    signature = private_key.sign(baseline_bytes)

    temporary_file = SIGNATURE_FILE.with_suffix(".sig.tmp")

    try:
        with temporary_file.open("xb") as file:
            file.write(signature)

        temporary_file.replace(SIGNATURE_FILE)

    finally:
        if temporary_file.exists():
            temporary_file.unlink()

    return True


def verify_baseline_signature():
    """Verify baseline authenticity using the trusted public key."""

    required_files = [
        BASELINE_FILE,
        PUBLIC_KEY_FILE,
        SIGNATURE_FILE
    ]

    for file_path in required_files:
        if not file_path.exists():
            raise FileNotFoundError(f"Required file missing: {file_path}")

    public_key = serialization.load_pem_public_key(
        PUBLIC_KEY_FILE.read_bytes()
    )

    if not isinstance(public_key, Ed25519PublicKey):
        raise ValueError("Invalid Ed25519 public key.")

    baseline_bytes = BASELINE_FILE.read_bytes()
    signature = SIGNATURE_FILE.read_bytes()

    try:
        public_key.verify(signature, baseline_bytes)
        return True

    except InvalidSignature:
        return False
