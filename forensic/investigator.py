
import argparse
import hashlib
import json
import sys

from datetime import datetime, timezone
from pathlib import Path

from checkpoint import (
    read_records,
    load_checkpoint,
    authenticate_checkpoint
)


ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(ROOT / "tests"))

from verify_chain import (
    calculate_hash,
    GENESIS_HASH
)


def investigate(records, checkpoint):

    findings = []
    record_results = []

    expected_count = checkpoint["record_count"]
    expected_hashes = checkpoint["record_hashes"]
    trusted_ledger = checkpoint["ledger_id"]

    seen_sequences = set()
    seen_ids = set()

    previous_record = None

    def finding(code, sequence, description):

        findings.append({
            "type": code,
            "sequence": sequence,
            "description": description
        })

    for record in records:

        sequence = record["sequence"]

        if type(sequence) is not int or sequence < 1:
            raise ValueError("Invalid record sequence")

        initial_findings = len(findings)

        if sequence in seen_sequences:
            finding(
                "DUPLICATE_SEQUENCE",
                sequence,
                "Sequence number occurs more than once"
            )

        seen_sequences.add(sequence)

        if record["event_id"] in seen_ids:
            finding(
                "DUPLICATE_EVENT_ID",
                sequence,
                "Event identifier occurs more than once"
            )

        seen_ids.add(record["event_id"])

        if record["ledger_id"] != trusted_ledger:
            finding(
                "LEDGER_ID_MISMATCH",
                sequence,
                "Record belongs to a different ledger"
            )

        if previous_record is None:

            if sequence != 1:
                finding(
                    "SEQUENCE_GAP",
                    sequence,
                    "Ledger does not begin at sequence 1"
                )

            elif record["previous_hash"] != GENESIS_HASH:
                finding(
                    "BROKEN_GENESIS",
                    sequence,
                    "First record has invalid previous hash"
                )

        else:

            expected_sequence = (
                previous_record["sequence"] + 1
            )

            if sequence != expected_sequence:

                finding(
                    "SEQUENCE_VIOLATION",
                    sequence,
                    f"Expected sequence {expected_sequence}"
                )

            elif (
                record["previous_hash"]
                != previous_record["record_hash"]
            ):

                finding(
                    "BROKEN_CHAIN",
                    sequence,
                    "Previous hash does not match preceding record"
                )

        calculated_hash = calculate_hash(record)

        if calculated_hash != record["record_hash"]:

            finding(
                "RECORD_HASH_MISMATCH",
                sequence,
                "Record content or protected metadata has changed"
            )

        checkpointed = sequence <= expected_count

        expected_hash = None

        if checkpointed:

            expected_hash = expected_hashes[sequence - 1]

            if record["record_hash"] != expected_hash:

                finding(
                    "CHECKPOINT_HASH_MISMATCH",
                    sequence,
                    "Stored hash differs from signed checkpoint"
                )

            if calculated_hash != expected_hash:

                finding(
                    "TRUSTED_CONTENT_MISMATCH",
                    sequence,
                    "Calculated hash differs from trusted fingerprint"
                )

        try:

            payload = json.loads(
                record["payload_json"]
            )

            if not isinstance(payload, dict):
                raise ValueError("Expected JSON object")

        except (json.JSONDecodeError, ValueError):

            payload = {}

            finding(
                "INVALID_PAYLOAD",
                sequence,
                "Activity payload is not a valid JSON object"
            )

        if len(findings) > initial_findings:

            status = "INTEGRITY_VIOLATION"

        elif checkpointed:

            status = "VERIFIED"

        else:

            status = "UNCHECKPOINTED"

        record_results.append({
            "sequence": sequence,
            "event_id": record["event_id"],
            "received_at": record["received_at"],
            "actor": payload.get("actor"),
            "action": payload.get("action"),
            "resource": payload.get("resource"),
            "stored_hash": record["record_hash"],
            "calculated_hash": calculated_hash,
            "trusted_hash": expected_hash,
            "checkpointed": checkpointed,
            "status": status
        })

        previous_record = record

    # Identify records missing from trusted history.

    for sequence in range(1, expected_count + 1):

        if sequence not in seen_sequences:

            finding(
                "MISSING_RECORD",
                sequence,
                "Checkpointed evidence record is absent"
            )

            record_results.append({
                "sequence": sequence,
                "status": "MISSING",
                "checkpointed": True
            })

    record_results.sort(
        key=lambda record: record["sequence"]
    )

    verified = sum(
        record["status"] == "VERIFIED"
        for record in record_results
    )

    missing = sum(
        record["status"] == "MISSING"
        for record in record_results
    )

    affected = sum(
        record["status"] == "INTEGRITY_VIOLATION"
        for record in record_results
    )

    uncheckpointed = sum(
        record["sequence"] > expected_count
        for record in records
    )

    if findings:

        overall_status = "INTEGRITY_VIOLATION"

    elif uncheckpointed:

        overall_status = "PARTIALLY_VERIFIED"

    else:

        overall_status = "VERIFIED"

    return {
        "project": "CloudLedger",
        "report_format": "CloudLedger:investigation:v1",
        "investigated_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "ledger_id": trusted_ledger,
        "checkpoint_signature": "VALID",
        "overall_status": overall_status,
        "summary": {
            "records_received": len(records),
            "checkpointed_records": expected_count,
            "verified_records": verified,
            "affected_records": affected,
            "missing_records": missing,
            "uncheckpointed_records": uncheckpointed,
            "total_findings": len(findings)
        },
        "findings": findings,
        "records": record_results
    }


def display_report(report):

    print("\n===== CLOUDLEDGER FORENSIC REPORT =====")

    print(
        f"Status: {report['overall_status']}"
    )

    print(
        f"Checkpoint signature: "
        f"{report['checkpoint_signature']}"
    )

    print("\n----- SUMMARY -----")

    for name, value in report.get(
        "summary", {}
    ).items():

        label = name.replace("_", " ").title()

        print(f"{label:25}: {value}")

    print("\n----- FINDINGS -----")

    if not report["findings"]:

        print("No integrity violations detected")

    for item in report["findings"]:

        print(
            f"Record {item['sequence']} | "
            f"{item['type']} | "
            f"{item['description']}"
        )


def main():

    parser = argparse.ArgumentParser(
        description="CloudLedger forensic investigator"
    )

    parser.add_argument(
        "export",
        help="Cloudflare D1 evidence export"
    )

    parser.add_argument(
        "--output",
        default=str(
            ROOT / "reports" / "investigation.json"
        )
    )

    args = parser.parse_args()

    output = Path(args.output)
    source = Path(args.export)

    if output.resolve() == source.resolve():
        print("ERROR: Report cannot overwrite evidence")
        return 2

    try:

        evidence_digest = hashlib.sha256(
            source.read_bytes()
        ).hexdigest()

        checkpoint = authenticate_checkpoint(
            load_checkpoint()
        )

        records = read_records(source)

        report = investigate(
            records,
            checkpoint
        )

        report["source_file"] = source.name
        report["source_sha256"] = evidence_digest

    except Exception as error:

        report = {
            "project": "CloudLedger",
            "overall_status": "VERIFICATION_ERROR",
            "checkpoint_signature": "NOT_CONFIRMED",
            "findings": [{
                "type": "VERIFICATION_ERROR",
                "sequence": None,
                "description": str(error)
            }]
        }

        output.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        output.write_text(
            json.dumps(report, indent=4),
            encoding="utf-8"
        )

        print(f"ERROR: {error}")
        print(f"Report saved: {output}")
        return 2

    output.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    output.write_text(
        json.dumps(report, indent=4),
        encoding="utf-8"
    )

    display_report(report)

    print(f"\nReport saved: {output}")

    if report["overall_status"] == "VERIFIED":
        return 0

    if report["overall_status"] == "PARTIALLY_VERIFIED":
        return 3

    return 1


if __name__ == "__main__":
    sys.exit(main())
