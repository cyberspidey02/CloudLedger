
import os
import sys
import json
import math
import time
import uuid
import statistics
import requests

from pathlib import Path
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor

ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(ROOT / "forensic"))

from checkpoint import (
    load_checkpoint,
    authenticate_checkpoint
)

from investigator import investigate


API_URL = os.environ.get(
    "CLOUDLEDGER_API_URL",
    "https://example.invalid"
).rstrip("/")

API_KEY = os.environ.get(
    "CLOUDLEDGER_API_KEY", ""
)

RUN_ID = uuid.uuid4().hex

HEADERS = {
    "Authorization": f"Bearer {API_KEY}"
}

OUTPUT = ROOT / "reports" / "benchmark-results.json"


def fetch_records():

    records = []
    cursor = 0

    while True:

        response = requests.get(
            f"{API_URL}/events",
            params={
                "after": cursor,
                "limit": 100
            },
            headers=HEADERS,
            timeout=30,
            allow_redirects=False
        )

        if response.status_code != 200:
            raise RuntimeError(
                f"Retrieval failed: HTTP {response.status_code}"
            )

        data = response.json()
        page = data["events"]

        if not page:
            break

        records.extend(page)

        next_cursor = data["next_after"]

        if next_cursor <= cursor:
            raise RuntimeError(
                "Invalid pagination cursor"
            )

        cursor = next_cursor

        if len(records) > 2000:
            raise RuntimeError(
                "Benchmark record limit exceeded"
            )

    return records


def submit_event(case_name, number):

    resource = (
        f"benchmark-{RUN_ID}-"
        f"{case_name}-{number}"
    )

    payload = {
        "actor": "benchmark-client",
        "action": "BENCHMARK_EVENT",
        "resource": resource,
        "details": {
            "run_id": RUN_ID,
            "test_case": case_name,
            "request_number": number
        }
    }

    start = time.perf_counter()

    result = {
        "resource": resource,
        "success": False,
        "event_id": None,
        "sequence": None
    }

    try:

        response = requests.post(
            f"{API_URL}/events",
            headers=HEADERS,
            json=payload,
            timeout=30,
            allow_redirects=False
        )

        result["http_status"] = response.status_code

        if response.status_code == 201:

            data = response.json()

            if (
                data["status"] == "RECORDED"
                and data["payload"]["resource"] == resource
            ):

                result["success"] = True
                result["event_id"] = data["event_id"]
                result["sequence"] = data["sequence"]

    except Exception as error:

        result["error"] = type(error).__name__

    result["latency_ms"] = round(
        (time.perf_counter() - start) * 1000,
        3
    )

    return result


def percentile_95(values):

    if not values:
        return None

    ordered = sorted(values)

    index = math.ceil(
        len(ordered) * 0.95
    ) - 1

    return round(ordered[index], 3)


def run_case(name, count, workers, checkpoint):

    print(f"\n===== {name.upper()} =====")

    start = time.perf_counter()

    with ThreadPoolExecutor(
        max_workers=workers
    ) as executor:

        results = list(
            executor.map(
                lambda i: submit_event(name, i),
                range(1, count + 1)
            )
        )

    duration = time.perf_counter() - start

    successful = [
        result
        for result in results
        if result["success"]
    ]

    latencies = [
        result["latency_ms"]
        for result in successful
    ]

    # Retrieve actual cloud data.

    retrieval_start = time.perf_counter()

    records = fetch_records()

    retrieval_ms = round(
        (time.perf_counter() - retrieval_start) * 1000,
        3
    )

    # Run the existing forensic engine.

    verification_start = time.perf_counter()

    forensic_report = investigate(
        records,
        checkpoint
    )

    verification_ms = round(
        (time.perf_counter() - verification_start) * 1000,
        3
    )

    stored_ids = {
        record["event_id"]
        for record in records
    }

    acknowledged_ids = {
        result["event_id"]
        for result in successful
    }

    missing_acknowledgements = sorted(
        acknowledged_ids - stored_ids
    )

    summary = {
        "test_case": name,
        "requests_sent": count,
        "concurrent_clients": workers,
        "successful_requests": len(successful),
        "failed_requests": count - len(successful),
        "success_rate_percent": round(
            len(successful) / count * 100,
            2
        ),
        "duration_seconds": round(duration, 3),
        "average_latency_ms": (
            round(statistics.mean(latencies), 3)
            if latencies else None
        ),
        "p95_latency_ms": percentile_95(latencies),
        "throughput_events_per_second": round(
            len(successful) / duration,
            3
        ),
        "cloud_records": len(records),
        "retrieval_time_ms": retrieval_ms,
        "verification_time_ms": verification_ms,
        "integrity_status": forensic_report[
            "overall_status"
        ],
        "integrity_findings": forensic_report[
            "summary"
        ]["total_findings"],
        "missing_acknowledged_events": (
            missing_acknowledgements
        ),
        "requests": results
    }

    for key, value in summary.items():

        if key not in ("requests",):
            print(f"{key:30}: {value}")

    return summary


def main():

    if not API_KEY:
        print("FAIL: CloudLedger API key missing")
        return 1

    if (not os.environ.get("CLOUDLEDGER_BENCHMARK_ALLOWED_URL")
        or API_URL != os.environ["CLOUDLEDGER_BENCHMARK_ALLOWED_URL"].rstrip("/")):
        print("FAIL: Unexpected benchmark destination")
        return 1

    checkpoint = authenticate_checkpoint(
        load_checkpoint()
    )

    baseline = fetch_records()

    initial_report = investigate(
        baseline,
        checkpoint
    )

    if initial_report["overall_status"] != "VERIFIED":

        print(
            "FAIL: Start with a fully verified ledger"
        )

        return 1

    print(f"Benchmark run: {RUN_ID}")

    print(
        f"Initial cloud records: {len(baseline)}"
    )

    cases = []

    experiments = [
        ("sequential", 10, 1),
        ("concurrent", 10, 4),
        ("larger_workload", 30, 4)
    ]

    for name, count, workers in experiments:

        result = run_case(
            name,
            count,
            workers,
            checkpoint
        )

        cases.append(result)

        if (
            result["integrity_findings"] > 0
            or result["missing_acknowledged_events"]
        ):

            print(
                "Stopping: integrity issue detected"
            )

            break

    report = {
        "project": "CloudLedger",
        "run_id": RUN_ID,
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "initial_records": len(baseline),
        "cases": cases
    }

    OUTPUT.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    OUTPUT.write_text(
        json.dumps(report, indent=4),
        encoding="utf-8"
    )

    print("\n===== BENCHMARK COMPLETED =====")

    print(f"Report saved: {OUTPUT}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
