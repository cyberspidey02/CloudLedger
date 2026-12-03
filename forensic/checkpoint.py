
import argparse
import base64
import getpass
import hashlib
import json
import os
import re
import sys

from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature

from cryptography.hazmat.primitives import serialization

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey
)


ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(ROOT / "tests"))

from verify_chain import verify_chain


TRUST_DIR = (
    Path(os.environ["LOCALAPPDATA"])
    / "CloudLedger-GitHub"
    / "trust"
)

PRIVATE_KEY = TRUST_DIR / "private_key.pem"
PUBLIC_KEY = TRUST_DIR / "public_key.pem"
LATEST_CHECKPOINT = TRUST_DIR / "latest_checkpoint.json"

FORMAT = "CloudLedger:checkpoint:v1"


def canonical_bytes(data):

    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False
    ).encode("utf-8")


def read_records(path):

    raw = json.loads(
        Path(path).read_text(encoding="utf-8-sig")
    )

    if (
        not isinstance(raw, list)
        or len(raw) != 1
        or not raw[0].get("success")
    ):
        raise ValueError("Invalid database export")

    records = raw[0]["results"]

    if not isinstance(records, list):
        raise ValueError("Invalid evidence records")

    return records


def initialize_keys():

    TRUST_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    if any(
        path.exists()
        for path in (
            PRIVATE_KEY,
            PUBLIC_KEY,
            LATEST_CHECKPOINT
        )
    ):
        raise ValueError(
            "Trust files already exist. "
            "Refusing to replace them."
        )

    password = getpass.getpass(
        "Create signing-key passphrase: "
    )

    confirmation = getpass.getpass(
        "Confirm passphrase: "
    )

    if len(password) < 12:
        raise ValueError(
            "Use a passphrase of at least 12 characters"
        )

    if password != confirmation:
        raise ValueError("Passphrases do not match")

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=(
            serialization.BestAvailableEncryption(
                password.encode("utf-8")
            )
        )
    )

    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=(
            serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )

    with PRIVATE_KEY.open("xb") as file:
        file.write(private_bytes)

    with PUBLIC_KEY.open("xb") as file:
        file.write(public_bytes)

    fingerprint = hashlib.sha256(
        public_bytes
    ).hexdigest()

    print("PASS: Ed25519 key pair generated")
    print(f"Trust directory: {TRUST_DIR}")
    print(f"Public-key fingerprint: {fingerprint}")
    print("Private key is encrypted")


def load_public_key():

    key = serialization.load_pem_public_key(
        PUBLIC_KEY.read_bytes()
    )

    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("Incorrect public-key type")

    return key


def authenticate_checkpoint(document):

    checkpoint = document["checkpoint"]

    signature = base64.b64decode(
        document["signature"],
        validate=True
    )

    public_key = load_public_key()

    try:

        public_key.verify(
            signature,
            canonical_bytes(checkpoint)
        )

    except InvalidSignature:

        raise ValueError(
            "Checkpoint signature is INVALID"
        ) from None

    if checkpoint["format"] != FORMAT:
        raise ValueError(
            "Unsupported checkpoint format"
        )

    hashes = checkpoint["record_hashes"]
    count = checkpoint["record_count"]

    if (
        type(count) is not int
        or count < 1
        or not isinstance(hashes, list)
        or len(hashes) != count
    ):
        raise ValueError(
            "Invalid checkpoint structure"
        )

    if not all(
        isinstance(value, str)
        and re.fullmatch(r"[0-9a-f]{64}", value)
        for value in hashes
    ):
        raise ValueError("Invalid checkpoint hashes")

    if hashes[-1] != checkpoint["head_hash"]:
        raise ValueError(
            "Invalid checkpoint head hash"
        )

    if not re.fullmatch(
        r"[0-9a-f]{32}",
        checkpoint["ledger_id"]
    ):
        raise ValueError("Invalid ledger identity")

    print("PASS: Checkpoint signature verified")

    return checkpoint


def compare_checkpoint(records, checkpoint):

    expected_count = checkpoint["record_count"]
    expected_hashes = checkpoint["record_hashes"]

    violations = []

    if len(records) < expected_count:
        violations.append(
            f"Missing records: expected at least "
            f"{expected_count}, found {len(records)}"
        )

    records_by_sequence = {
        record["sequence"]: record
        for record in records
    }

    for sequence, expected_hash in enumerate(
        expected_hashes,
        start=1
    ):

        record = records_by_sequence.get(sequence)

        if record is None:

            violations.append(
                f"Record {sequence}: missing"
            )

            continue

        if (
            record["ledger_id"]
            != checkpoint["ledger_id"]
        ):
            violations.append(
                f"Record {sequence}: "
                "ledger identity mismatch"
            )

        if record["record_hash"] != expected_hash:

            violations.append(
                f"Record {sequence}: differs "
                "from signed checkpoint"
            )

    if violations:

        print("\n----- CHECKPOINT VIOLATIONS -----")

        for violation in violations:
            print(violation)

        raise ValueError(
            "Trusted evidence history does not match"
        )

    print(
        f"PASS: All {expected_count} "
        "checkpointed records match"
    )

    uncheckpointed = len(records) - expected_count

    print(
        f"Uncheckpointed records: {uncheckpointed}"
    )

    if uncheckpointed:
        print(
            "New records are chain-consistent "
            "but not yet independently signed"
        )


def load_checkpoint():

    if not LATEST_CHECKPOINT.exists():

        raise ValueError(
            "No trusted checkpoint exists"
        )

    return json.loads(
        LATEST_CHECKPOINT.read_text(
            encoding="utf-8"
        )
    )


def create_checkpoint(export_path, first=False):

    records = read_records(export_path)

    if not verify_chain(records):
        raise ValueError("Hash chain verification failed")

    if LATEST_CHECKPOINT.exists():

        if first:
            raise ValueError(
                "A trusted checkpoint already exists"
            )

        old_checkpoint = authenticate_checkpoint(
            load_checkpoint()
        )

        compare_checkpoint(
            records,
            old_checkpoint
        )

    elif not first:

        raise ValueError(
            "No checkpoint exists. "
            "Use --first only for initial enrollment."
        )

    password = getpass.getpass(
        "Signing-key passphrase: "
    )

    private_key = serialization.load_pem_private_key(
        PRIVATE_KEY.read_bytes(),
        password=password.encode("utf-8")
    )

    if not isinstance(
        private_key,
        Ed25519PrivateKey
    ):
        raise ValueError("Incorrect signing-key type")

    public_key = load_public_key()

    expected_public = public_key.public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw
    )

    actual_public = (
        private_key.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw
        )
    )

    if actual_public != expected_public:
        raise ValueError("Signing-key pair mismatch")

    checkpoint = {
        "format": FORMAT,
        "ledger_id": records[0]["ledger_id"],
        "created_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "record_count": len(records),
        "head_hash": records[-1]["record_hash"],
        "record_hashes": [
            record["record_hash"]
            for record in records
        ]
    }

    signature = private_key.sign(
        canonical_bytes(checkpoint)
    )

    document = {
        "checkpoint": checkpoint,
        "signature": base64.b64encode(
            signature
        ).decode("ascii")
    }

    authenticate_checkpoint(document)

    temporary = LATEST_CHECKPOINT.with_suffix(
        ".tmp"
    )

    temporary.write_text(
        json.dumps(document, indent=4),
        encoding="utf-8"
    )

    temporary.replace(LATEST_CHECKPOINT)

    print("\n----- SIGNED CHECKPOINT -----")

    print(f"Ledger ID: {checkpoint['ledger_id']}")

    print(
        f"Records protected: "
        f"{checkpoint['record_count']}"
    )

    print(f"Head hash: {checkpoint['head_hash']}")
    print(f"Trusted file: {LATEST_CHECKPOINT}")

    print("PASS: Trusted checkpoint created")


def verify_export(export_path):

    checkpoint = authenticate_checkpoint(
        load_checkpoint()
    )

    records = read_records(export_path)

    if not verify_chain(records):
        raise ValueError(
            "Hash chain integrity violation"
        )

    compare_checkpoint(
        records,
        checkpoint
    )

    print("\nPASS: Trusted evidence verified")


def main():

    parser = argparse.ArgumentParser(
        description="CloudLedger checkpoint engine"
    )

    commands = parser.add_subparsers(
        dest="command",
        required=True
    )

    commands.add_parser("init")

    sign = commands.add_parser("sign")
    sign.add_argument("export")
    sign.add_argument(
        "--first",
        action="store_true"
    )

    verify = commands.add_parser("verify")
    verify.add_argument("export")

    args = parser.parse_args()

    try:

        if args.command == "init":
            initialize_keys()

        elif args.command == "sign":
            create_checkpoint(
                args.export,
                args.first
            )

        elif args.command == "verify":
            verify_export(args.export)

        return 0

    except Exception as error:

        print(f"\nFAIL: {error}")

        return 1


if __name__ == "__main__":
    sys.exit(main())
