
import argparse
import base64
import hashlib
import json
import re
import sys

from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey
)


GENESIS_HASH = "0" * 64
HASH_FORMAT = "CloudLedger:v1"
CHECKPOINT_FORMAT = "CloudLedger:checkpoint:v1"


def sha256(data):

    return hashlib.sha256(data).hexdigest()


def canonical_bytes(data):

    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False
    ).encode("utf-8")


def reject_duplicate_keys(pairs):

    result = {}

    for key, value in pairs:

        if key in result:
            raise ValueError(
                f"Duplicate JSON key: {key}"
            )

        result[key] = value

    return result


def read_json(path):

    return json.loads(
        path.read_text(encoding="utf-8-sig"),
        object_pairs_hook=reject_duplicate_keys
    )


def valid_hash(value):

    return (
        isinstance(value, str)
        and re.fullmatch(r"[0-9a-f]{64}", value)
        is not None
    )


def calculate_hash(record):

    content = "\n".join([
        HASH_FORMAT,
        record["ledger_id"],
        str(record["sequence"]),
        record["event_id"],
        record["received_at"],
        record["previous_hash"],
        record["payload_json"]
    ])

    return sha256(content.encode("utf-8"))


def verify_package(
    folder,
    trusted_fingerprint,
    trusted_checkpoint_hash
):

    evidence_path = folder / "evidence.json"
    checkpoint_path = folder / "checkpoint.json"
    public_key_path = folder / "public_key.pem"

    for path in (
        evidence_path,
        checkpoint_path,
        public_key_path
    ):

        if not path.is_file():

            raise ValueError(
                f"Missing package file: {path.name}"
            )

    # Verify the independently trusted public key.

    public_bytes = public_key_path.read_bytes()

    actual_fingerprint = sha256(public_bytes)

    if actual_fingerprint != trusted_fingerprint:

        raise ValueError(
            "Public-key fingerprint mismatch"
        )

    print("PASS: Trusted public key confirmed")

    public_key = serialization.load_pem_public_key(
        public_bytes
    )

    if not isinstance(public_key, Ed25519PublicKey):

        raise ValueError(
            "Unsupported public-key algorithm"
        )

    # Reject substituted or older checkpoints.

    actual_checkpoint_hash = sha256(
        checkpoint_path.read_bytes()
    )

    if actual_checkpoint_hash != trusted_checkpoint_hash:

        raise ValueError(
            "Trusted checkpoint fingerprint mismatch"
        )

    print("PASS: Trusted checkpoint identity confirmed")

    # Verify the checkpoint digital signature.

    document = read_json(checkpoint_path)

    checkpoint = document["checkpoint"]

    signature = base64.b64decode(
        document["signature"],
        validate=True
    )

    try:

        public_key.verify(
            signature,
            canonical_bytes(checkpoint)
        )

    except InvalidSignature:

        raise ValueError(
            "Invalid Ed25519 checkpoint signature"
        ) from None

    print("PASS: Ed25519 signature verified")

    if checkpoint["format"] != CHECKPOINT_FORMAT:

        raise ValueError(
            "Unsupported checkpoint format"
        )

    expected_count = checkpoint["record_count"]
    expected_hashes = checkpoint["record_hashes"]
    ledger_id = checkpoint["ledger_id"]

    if (
        type(expected_count) is not int
        or expected_count < 1
        or not isinstance(expected_hashes, list)
        or len(expected_hashes) != expected_count
        or not all(
            valid_hash(value)
            for value in expected_hashes
        )
        or checkpoint["head_hash"] != expected_hashes[-1]
    ):

        raise ValueError(
            "Invalid checkpoint structure"
        )

    if not re.fullmatch(
        r"[0-9a-f]{32}",
        ledger_id
    ):

        raise ValueError("Invalid ledger identity")

    # Read exported evidence.

    raw = read_json(evidence_path)

    if (
        not isinstance(raw, list)
        or len(raw) != 1
        or raw[0].get("success") is not True
    ):

        raise ValueError(
            "Invalid evidence export"
        )

    records = raw[0]["results"]

    if not isinstance(records, list):

        raise ValueError(
            "Invalid evidence records"
        )

    violations = []

    if len(records) < expected_count:

        violations.append(
            f"Evidence incomplete: expected at least "
            f"{expected_count}, found {len(records)}"
        )

    previous_hash = GENESIS_HASH
    seen_ids = set()
    seen_sequences = set()

    for position, record in enumerate(
        records,
        start=1
    ):

        sequence = record["sequence"]
        errors = []

        if type(sequence) is not int or sequence < 1:

            raise ValueError(
                "Invalid sequence number"
            )

        if sequence != position:

            errors.append(
                f"Expected sequence {position}"
            )

        if sequence in seen_sequences:

            errors.append(
                "Duplicate sequence"
            )

        seen_sequences.add(sequence)

        if record["ledger_id"] != ledger_id:

            errors.append(
                "Ledger identity mismatch"
            )

        event_id = record["event_id"]

        if not isinstance(event_id, str) or not re.fullmatch(
            r"[0-9a-f]{8}-[0-9a-f]{4}-"
            r"[0-9a-f]{4}-[0-9a-f]{4}-"
            r"[0-9a-f]{12}",
            event_id
        ):

            errors.append(
                "Invalid event identifier"
            )

        if event_id in seen_ids:

            errors.append(
                "Duplicate event identifier"
            )

        seen_ids.add(event_id)

        if not re.fullmatch(
            r"\d{4}-\d{2}-\d{2}T"
            r"\d{2}:\d{2}:\d{2}\.\d{3}Z",
            record["received_at"]
        ):

            errors.append(
                "Invalid timestamp format"
            )

        if not valid_hash(record["previous_hash"]):

            errors.append(
                "Invalid previous hash"
            )

        if not valid_hash(record["record_hash"]):

            errors.append(
                "Invalid record hash"
            )

        if record["previous_hash"] != previous_hash:

            errors.append(
                "Broken hash chain"
            )

        calculated_hash = calculate_hash(record)

        if calculated_hash != record["record_hash"]:

            errors.append(
                "Record content hash mismatch"
            )

        if sequence <= expected_count:

            trusted_hash = expected_hashes[
                sequence - 1
            ]

            if calculated_hash != trusted_hash:

                errors.append(
                    "Evidence differs from signed checkpoint"
                )

        try:

            payload = json.loads(
                record["payload_json"]
            )

            if not isinstance(payload, dict):

                errors.append(
                    "Invalid activity payload"
                )

        except json.JSONDecodeError:

            errors.append(
                "Invalid payload JSON"
            )

        if errors:

            for error in errors:

                violations.append(
                    f"Record {sequence}: {error}"
                )

            print(f"[FAIL] Record {sequence}")

        elif sequence > expected_count:

            print(
                f"[UNSIGNED] Record {sequence}"
            )

        else:

            print(f"[PASS] Record {sequence}")

        previous_hash = record["record_hash"]

    # Identify missing trusted records.

    for sequence in range(
        1,
        expected_count + 1
    ):

        if sequence not in seen_sequences:

            violations.append(
                f"Record {sequence}: missing evidence"
            )

    unsigned_count = sum(
        record["sequence"] > expected_count
        for record in records
    )

    print("\n===== OFFLINE VERIFICATION REPORT =====")

    print(f"Ledger ID: {ledger_id}")

    print(
        f"Expected signed records: {expected_count}"
    )

    print(f"Received records: {len(records)}")

    print(
        f"Uncheckpointed records: {unsigned_count}"
    )

    print(
        f"Integrity violations: {len(violations)}"
    )

    print(
        f"Evidence SHA-256: "
        f"{sha256(evidence_path.read_bytes())}"
    )

    if violations:

        for violation in violations:

            print(violation)

        print(
            "\nRESULT: EVIDENCE REJECTED"
        )

        return 1

    if unsigned_count:

        print(
            "\nRESULT: PARTIALLY VERIFIED"
        )

        print(
            "Additional records are not "
            "covered by the trusted checkpoint"
        )

        return 3

    print(
        "\nRESULT: EVIDENCE INTEGRITY VERIFIED"
    )

    return 0


def main():

    parser = argparse.ArgumentParser(
        description=(
            "CloudLedger Standalone "
            "Offline Evidence Verifier"
        )
    )

    parser.add_argument(
        "package",
        type=Path
    )

    parser.add_argument(
        "--fingerprint",
        required=True
    )

    parser.add_argument(
        "--checkpoint-sha256",
        required=True
    )

    args = parser.parse_args()

    try:

        fingerprint = args.fingerprint.lower()

        checkpoint_hash = (
            args.checkpoint_sha256.lower()
        )

        if not valid_hash(fingerprint):

            raise ValueError(
                "Invalid public-key fingerprint"
            )

        if not valid_hash(checkpoint_hash):

            raise ValueError(
                "Invalid checkpoint fingerprint"
            )

        return verify_package(
            args.package,
            fingerprint,
            checkpoint_hash
        )

    except Exception as error:

        print(f"FAIL: {error}")

        print(
            "RESULT: EVIDENCE NOT VERIFIED"
        )

        return 1


if __name__ == "__main__":

    sys.exit(main())
