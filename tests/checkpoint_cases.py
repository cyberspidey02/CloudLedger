
import copy
import json
import sys

from pathlib import Path

from verify_chain import (
    calculate_hash,
    GENESIS_HASH
)


ROOT = Path(__file__).resolve().parents[1]

EVIDENCE = ROOT / "evidence"

sys.path.insert(
    0,
    str(ROOT / "forensic")
)

from checkpoint import (
    load_checkpoint,
    authenticate_checkpoint
)


def save_export(name, data):

    path = EVIDENCE / name

    path.write_text(
        json.dumps(data, indent=4),
        encoding="utf-8"
    )

    print(f"Created: {path.name}")


def main():

    source = (
        EVIDENCE
        / "ledger-checkpoint-original.json"
    )

    original = json.loads(
        source.read_text(
            encoding="utf-8-sig"
        )
    )

    if len(original[0]["results"]) < 3:

        raise ValueError(
            "At least three records are required"
        )

    # Test 1: rewritten history in a test copy.

    rewritten = copy.deepcopy(original)

    records = rewritten[0]["results"]

    payload = json.loads(
        records[1]["payload_json"]
    )

    payload["action"] = "ALTERED_ACTIVITY"

    records[1]["payload_json"] = json.dumps(
        payload,
        separators=(",", ":")
    )

    previous = GENESIS_HASH

    for record in records:

        record["previous_hash"] = previous

        record["record_hash"] = (
            calculate_hash(record)
        )

        previous = record["record_hash"]

    save_export(
        "ledger-rewritten.json",
        rewritten
    )

    # Test 2: remove final record in a test copy.

    truncated = copy.deepcopy(original)

    truncated[0]["results"].pop()

    save_export(
        "ledger-truncated.json",
        truncated
    )

    # Test 3: modify a copy of the checkpoint.

    forged = copy.deepcopy(
        load_checkpoint()
    )

    forged["checkpoint"]["created_at"] = (
        "2000-01-01T00:00:00+00:00"
    )

    try:

        authenticate_checkpoint(forged)

    except ValueError as error:

        if "signature is INVALID" not in str(error):
            raise

        print(
            "PASS: Modified checkpoint "
            "signature rejected"
        )

    else:

        print(
            "FAIL: Modified checkpoint accepted"
        )

        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
