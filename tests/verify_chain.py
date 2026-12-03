
import hashlib
import json
import re
import sys
from pathlib import Path


GENESIS_HASH = "0" * 64


def calculate_hash(record):

    hash_input = "\n".join([
        "CloudLedger:v1",
        record["ledger_id"],
        str(record["sequence"]),
        record["event_id"],
        record["received_at"],
        record["previous_hash"],
        record["payload_json"]
    ])

    return hashlib.sha256(
        hash_input.encode("utf-8")
    ).hexdigest()


def verify_chain(records):

    if not records:
        print("FAIL: No ledger records found")
        return False

    previous_hash = GENESIS_HASH
    expected_sequence = 1
    ledger_id = records[0]["ledger_id"]
    seen_ids = set()
    violations = []

    if not re.fullmatch(r"[0-9a-f]{32}", ledger_id):
        violations.append("Invalid ledger identity")

    for record in records:

        sequence = record["sequence"]
        errors = []

        if sequence != expected_sequence:
            errors.append("Unexpected sequence")

        if record["ledger_id"] != ledger_id:
            errors.append("Ledger identity mismatch")

        if record["event_id"] in seen_ids:
            errors.append("Duplicate event identifier")

        seen_ids.add(record["event_id"])

        if record["previous_hash"] != previous_hash:
            errors.append("Previous hash mismatch")

        calculated_hash = calculate_hash(record)

        if calculated_hash != record["record_hash"]:
            errors.append("Record hash mismatch")

        try:
            payload = json.loads(record["payload_json"])

            if not isinstance(payload, dict):
                errors.append("Invalid payload object")

        except json.JSONDecodeError:
            errors.append("Invalid payload JSON")

        if errors:

            for error in errors:
                violations.append(
                    f"Record {sequence}: {error}"
                )

            print(f"[FAIL] Record {sequence}")

        else:
            print(f"[PASS] Record {sequence}")

        previous_hash = record["record_hash"]
        expected_sequence = sequence + 1

    print("\n----- VERIFICATION SUMMARY -----")
    print(f"Ledger ID       : {ledger_id}")
    print(f"Records checked : {len(records)}")
    print(f"Violations      : {len(violations)}")
    print(f"Final hash      : {previous_hash}")

    if violations:

        for violation in violations:
            print(violation)

        print("\nFAIL: Hash chain integrity violation")
        return False

    print("\nPASS: Hash chain independently verified")
    return True


def main():

    if len(sys.argv) != 2:
        print("Usage: python verify_chain.py <export.json>")
        return 1

    try:

        path = Path(sys.argv[1])

        raw = json.loads(
            path.read_text(encoding="utf-8-sig")
        )

        if not raw or not raw[0].get("success"):
            raise ValueError("Invalid database export")

        records = raw[0]["results"]

        return 0 if verify_chain(records) else 1

    except Exception as error:

        print(f"FAIL: Verification error: {error}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
