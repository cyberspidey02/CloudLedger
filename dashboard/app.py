
import hashlib
import io
import json
import os
import sys
import zipfile

from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import requests
import streamlit as st


ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(ROOT / "forensic"))

from checkpoint import (
    authenticate_checkpoint,
    PUBLIC_KEY,
    LATEST_CHECKPOINT
)

from investigator import investigate


API_URL = os.environ.get(
    "CLOUDLEDGER_API_URL",
    "https://example.invalid"
).rstrip("/")

API_KEY = os.environ.get(
    "CLOUDLEDGER_API_KEY", ""
)

MAX_RECORDS = 2000


st.set_page_config(
    page_title="CloudLedger",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)


st.markdown("""
<style>

[data-testid="stSidebar"] {
    border-right: 1px solid #3F3F46;
}

[data-testid="stMetric"] {
    background: #18181B;
    border: 1px solid #3F3F46;
    border-radius: 12px;
    padding: 18px;
}

[data-testid="stMetricValue"] {
    color: #F4F4F5;
}

[data-testid="stHeader"] {
    background: #09090B;
}

.ledger-brand {
    color: #E63946;
    font-size: 38px;
    font-weight: 800;
    letter-spacing: 3px;
}

.ledger-subtitle {
    color: #A1A1AA;
    font-size: 14px;
    letter-spacing: 2px;
    margin-bottom: 22px;
}

</style>
""", unsafe_allow_html=True)


# ----------------------------------
# Cloud API integration
# ----------------------------------

def api_request(method, path, **kwargs):

    parsed = urlsplit(API_URL)

    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or not parsed.hostname.endswith(".workers.dev")
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or parsed.path not in ("", "/")
    ):
        raise ValueError("Invalid Cloudflare Worker URL")

    if not API_KEY:
        raise ValueError("Cloud API key is not configured")

    response = requests.request(
        method,
        API_URL + path,
        headers={
            "Authorization": f"Bearer {API_KEY}"
        },
        timeout=30,
        allow_redirects=False,
        **kwargs
    )

    if not 200 <= response.status_code < 300:
        raise RuntimeError(
            f"Cloud API returned HTTP {response.status_code}"
        )

    return response.json()


def fetch_all_records():

    records = []
    cursor = 0
    ledger_id = None

    while True:

        result = api_request(
            "GET",
            f"/events?after={cursor}&limit=100"
        )

        current_id = result["ledger_id"]

        if ledger_id is None:
            ledger_id = current_id

        elif ledger_id != current_id:
            raise ValueError(
                "Ledger identity changed during retrieval"
            )

        page = result["events"]

        if not isinstance(page, list):
            raise ValueError("Invalid cloud response")

        if not page:
            break

        records.extend(page)

        if len(records) > MAX_RECORDS:
            raise ValueError(
                "Dataset exceeds the 2000-record demo limit"
            )

        next_cursor = result["next_after"]

        if next_cursor <= cursor:
            raise ValueError(
                "Cloud pagination did not advance"
            )

        cursor = next_cursor

    return records


def encode_evidence(records):

    return json.dumps(
        [{
            "success": True,
            "results": records
        }],
        ensure_ascii=True,
        indent=4
    ).encode("utf-8")


def refresh_cloud():

    try:

        health = api_request("GET", "/health")

        if health.get("database") != "CONNECTED":
            raise ValueError(
                "Database connection not confirmed"
            )

        records = fetch_all_records()

        st.session_state["snapshot"] = (
            encode_evidence(records)
        )

        st.session_state["fetched_at"] = (
            datetime.now(timezone.utc).isoformat()
        )

        st.session_state["cloud_error"] = None

        return True

    except Exception as error:

        st.session_state["snapshot"] = None

        st.session_state["cloud_error"] = str(error)

        return False


# ----------------------------------
# Forensic verification
# ----------------------------------

def reject_duplicate_keys(pairs):

    output = {}

    for key, value in pairs:

        if key in output:
            raise ValueError(
                f"Duplicate JSON key: {key}"
            )

        output[key] = value

    return output


def decode_evidence(data):

    raw = json.loads(
        data.decode("utf-8-sig"),
        object_pairs_hook=reject_duplicate_keys
    )

    if (
        not isinstance(raw, list)
        or len(raw) != 1
        or not isinstance(raw[0], dict)
        or raw[0].get("success") is not True
    ):
        raise ValueError("Invalid evidence format")

    records = raw[0]["results"]

    if not isinstance(records, list):
        raise ValueError("Invalid evidence records")

    if len(records) > MAX_RECORDS:
        raise ValueError(
            "Dataset exceeds the demo record limit"
        )

    return records


def trusted_checkpoint():

    checkpoint_bytes = (
        LATEST_CHECKPOINT.read_bytes()
    )

    public_bytes = PUBLIC_KEY.read_bytes()

    document = json.loads(
        checkpoint_bytes.decode("utf-8"),
        object_pairs_hook=reject_duplicate_keys
    )

    checkpoint = authenticate_checkpoint(document)

    return (
        checkpoint,
        checkpoint_bytes,
        public_bytes
    )


def analyse_evidence(data, source):

    checkpoint, _, _ = trusted_checkpoint()

    records = decode_evidence(data)

    report = investigate(
        records,
        checkpoint
    )

    report["source_file"] = source

    report["source_sha256"] = (
        hashlib.sha256(data).hexdigest()
    )

    return report


def report_status(report):

    status = report["overall_status"]

    if status == "VERIFIED":

        st.success(
            "VERIFIED — Evidence matches the trusted checkpoint"
        )

    elif status == "PARTIALLY_VERIFIED":

        st.warning(
            "PARTIALLY VERIFIED — New unsigned records exist"
        )

    else:

        st.error(
            "INTEGRITY VIOLATION — Evidence has inconsistencies"
        )


def show_metrics(report):

    summary = report["summary"]

    columns = st.columns(4)

    columns[0].metric(
        "Records received",
        summary["records_received"]
    )

    columns[1].metric(
        "Verified records",
        summary["verified_records"]
    )

    columns[2].metric(
        "Affected records",
        summary["affected_records"]
    )

    columns[3].metric(
        "Missing records",
        summary["missing_records"]
    )

    columns = st.columns(3)

    columns[0].metric(
        "Checkpointed",
        summary["checkpointed_records"]
    )

    columns[1].metric(
        "Uncheckpointed",
        summary["uncheckpointed_records"]
    )

    columns[2].metric(
        "Total findings",
        summary["total_findings"]
    )


def show_investigation(report):

    report_status(report)

    show_metrics(report)

    st.subheader("Forensic findings")

    if report["findings"]:

        st.dataframe(
            report["findings"],
            use_container_width=True,
            hide_index=True
        )

    else:

        st.success(
            "No integrity violations detected"
        )

    st.subheader("Record-level analysis")

    st.dataframe(
        report["records"],
        use_container_width=True,
        hide_index=True
    )

    st.caption("Acquired evidence SHA-256")

    st.code(
        report["source_sha256"],
        language=None
    )

    st.download_button(
        "Download investigation report",
        data=json.dumps(
            report,
            indent=4
        ),
        file_name="cloudledger-investigation.json",
        mime="application/json"
    )


# ----------------------------------
# Sidebar navigation
# ----------------------------------

if "snapshot" not in st.session_state:
    st.session_state["snapshot"] = None

if "cloud_error" not in st.session_state:
    st.session_state["cloud_error"] = None


with st.sidebar:

    st.markdown(
        '<div class="ledger-brand" '
        'style="font-size:25px">CLOUDLEDGER</div>',
        unsafe_allow_html=True
    )

    st.caption("Forensic Investigation Console")

    st.divider()

    page = st.radio(
        "Navigation",
        [
            "Overview",
            "Live Cloud Activity",
            "Cryptographic Ledger",
            "Forensic Investigation",
            "Trusted Checkpoints",
            "Evidence Export"
        ]
    )

    st.divider()

    if st.button(
        "Connect / Refresh Cloud",
        type="primary",
        use_container_width=True
    ):

        with st.spinner("Retrieving cloud evidence..."):
            refresh_cloud()

    if st.session_state["snapshot"] is not None:

        st.success("Cloud snapshot acquired")

        st.caption(
            st.session_state["fetched_at"]
        )

    elif st.session_state["cloud_error"]:

        st.error(
            st.session_state["cloud_error"]
        )

    else:

        st.info("Cloud not connected")

    st.divider()

    st.caption("Cloudflare Workers + D1")
    st.caption("SHA-256 + Ed25519")
    st.caption("Local forensic processing")


st.markdown(
    '<div class="ledger-brand">CLOUDLEDGER</div>',
    unsafe_allow_html=True
)

st.markdown(
    '<div class="ledger-subtitle">'
    'TAMPER-EVIDENT CLOUD LOGGING & FORENSICS'
    '</div>',
    unsafe_allow_html=True
)


snapshot = st.session_state["snapshot"]


# ----------------------------------
# Page 1: Overview
# ----------------------------------

if page == "Overview":

    st.header("Security Overview")

    if snapshot is None:

        st.info(
            "Select Connect / Refresh Cloud "
            "to retrieve your evidence."
        )

    else:

        try:

            report = analyse_evidence(
                snapshot,
                "live-cloud-api.json"
            )

            report_status(report)

            show_metrics(report)

            st.subheader("Cloud environment")

            st.write("Provider: Cloudflare")
            st.write("Database: D1")
            st.write("Hash algorithm: SHA-256")
            st.write("Signature algorithm: Ed25519")

            st.caption("Ledger identity")
            st.code(report["ledger_id"])

            st.subheader("Latest investigation")

            if report["findings"]:

                st.dataframe(
                    report["findings"],
                    hide_index=True,
                    use_container_width=True
                )

            else:

                st.success(
                    "No integrity violations detected"
                )

        except Exception as error:

            st.error(
                f"Verification unavailable: {error}"
            )


# ----------------------------------
# Page 2: Live Cloud Activity
# ----------------------------------

elif page == "Live Cloud Activity":

    st.header("Live Cloud Activity")

    st.write(
        "Submit authenticated activity records "
        "to your real cloud database."
    )

    with st.form("event_form"):

        actor = st.text_input("Actor")

        action = st.text_input("Activity type")

        resource = st.text_input("Resource")

        details = st.text_area(
            "Activity details (JSON)",
            value="{}"
        )

        file = st.file_uploader(
            "Optional: calculate a real file hash"
        )

        submitted = st.form_submit_button(
            "Record Cloud Activity",
            type="primary"
        )

    if submitted:

        try:

            metadata = json.loads(details)

            if not isinstance(metadata, dict):
                raise ValueError(
                    "Activity details must be a JSON object"
                )

            if file is not None:

                content = file.getvalue()

                action = "FILE_HASH_COMPUTED"
                resource = file.name

                metadata["sha256"] = (
                    hashlib.sha256(content).hexdigest()
                )

                metadata["size_bytes"] = len(content)
                metadata["algorithm"] = "SHA-256"

            if not all(
                value.strip()
                for value in (actor, action, resource)
            ):
                raise ValueError(
                    "Actor, action and resource are required"
                )

            event = api_request(
                "POST",
                "/events",
                json={
                    "actor": actor,
                    "action": action,
                    "resource": resource,
                    "details": metadata
                }
            )

            st.success(
                f"Activity recorded. "
                f"Sequence: {event['sequence']}"
            )

            st.json(event)

            if not refresh_cloud():
                st.warning(
                    "Event recorded, but refresh failed"
                )

        except Exception as error:

            st.error(str(error))

    st.divider()

    st.subheader("Recent cloud activities")

    current = st.session_state["snapshot"]

    if current is not None:

        try:

            rows = []

            for record in decode_evidence(current):

                payload = json.loads(
                    record["payload_json"]
                )

                rows.append({
                    "Sequence": record["sequence"],
                    "Time": record["received_at"],
                    "Actor": payload.get("actor"),
                    "Action": payload.get("action"),
                    "Resource": payload.get("resource")
                })

            st.dataframe(
                list(reversed(rows)),
                hide_index=True,
                use_container_width=True
            )

        except Exception as error:

            st.error(str(error))


# ----------------------------------
# Page 3: Cryptographic Ledger
# ----------------------------------

elif page == "Cryptographic Ledger":

    st.header("Cryptographic Ledger")

    if snapshot is None:

        st.info("Connect to the cloud first.")

    else:

        try:

            records = decode_evidence(snapshot)

            st.metric(
                "Retrieved ledger records",
                len(records)
            )

            st.dataframe(
                [{
                    "Sequence": r["sequence"],
                    "Event ID": r["event_id"],
                    "Previous Hash": r["previous_hash"],
                    "Record Hash": r["record_hash"]
                } for r in records],
                hide_index=True,
                use_container_width=True
            )

            if records:

                position = st.selectbox(
                    "Inspect evidence record",
                    range(len(records)),
                    format_func=lambda i: (
                        f"Record {records[i]['sequence']}"
                    )
                )

                record = records[position]

                st.caption("Previous record hash")
                st.code(record["previous_hash"])

                st.caption("Current record hash")
                st.code(record["record_hash"])

                st.json(record)

        except Exception as error:

            st.error(str(error))


# ----------------------------------
# Page 4: Forensic Investigation
# ----------------------------------

elif page == "Forensic Investigation":

    st.header("Forensic Investigation")

    source = st.radio(
        "Evidence source",
        [
            "Live cloud snapshot",
            "Upload evidence JSON"
        ],
        horizontal=True
    )

    evidence = None
    source_name = None

    if source == "Live cloud snapshot":

        evidence = snapshot
        source_name = "live-cloud-api.json"

    else:

        uploaded = st.file_uploader(
            "Select evidence export",
            type=["json"]
        )

        if uploaded is not None:

            evidence = uploaded.getvalue()
            source_name = uploaded.name

    if evidence is None:

        st.info("Select an evidence source.")

    else:

        try:

            report = analyse_evidence(
                evidence,
                source_name
            )

            show_investigation(report)

        except Exception as error:

            st.error(
                f"Evidence verification failed: {error}"
            )


# ----------------------------------
# Page 5: Trusted Checkpoints
# ----------------------------------

elif page == "Trusted Checkpoints":

    st.header("Trusted Checkpoints")

    try:

        checkpoint, cp_bytes, public_bytes = (
            trusted_checkpoint()
        )

        st.success(
            "Ed25519 checkpoint signature is valid"
        )

        st.metric(
            "Signed records",
            checkpoint["record_count"]
        )

        st.write(
            "Created at:",
            checkpoint["created_at"]
        )

        st.caption("Trusted ledger identity")
        st.code(checkpoint["ledger_id"])

        st.caption("Signed head hash")
        st.code(checkpoint["head_hash"])

        st.caption("Public-key SHA-256 fingerprint")
        st.code(
            hashlib.sha256(
                public_bytes
            ).hexdigest()
        )

        st.caption("Checkpoint SHA-256 fingerprint")
        st.code(
            hashlib.sha256(
                cp_bytes
            ).hexdigest()
        )

        st.download_button(
            "Download signed checkpoint",
            data=cp_bytes,
            file_name="checkpoint.json",
            mime="application/json"
        )

        st.download_button(
            "Download public key",
            data=public_bytes,
            file_name="public_key.pem",
            mime="application/x-pem-file"
        )

        st.info(
            "New checkpoints must be signed "
            "through the local signing utility. "
            "The dashboard never loads the private key."
        )

    except Exception as error:

        st.error(
            f"Trusted checkpoint unavailable: {error}"
        )


# ----------------------------------
# Page 6: Evidence Export
# ----------------------------------

elif page == "Evidence Export":

    st.header("Forensic Evidence Export")

    if snapshot is None:

        st.info("Connect to the cloud first.")

    else:

        st.download_button(
            "Download raw cloud evidence",
            data=snapshot,
            file_name="evidence.json",
            mime="application/json"
        )

        try:

            checkpoint, cp_bytes, public_bytes = (
                trusted_checkpoint()
            )

            report = investigate(
                decode_evidence(snapshot),
                checkpoint
            )

            report_status(report)

            if report["overall_status"] == "VERIFIED":

                buffer = io.BytesIO()

                with zipfile.ZipFile(
                    buffer,
                    "w",
                    zipfile.ZIP_DEFLATED
                ) as archive:

                    archive.writestr(
                        "evidence.json",
                        snapshot
                    )

                    archive.writestr(
                        "checkpoint.json",
                        cp_bytes
                    )

                    archive.writestr(
                        "public_key.pem",
                        public_bytes
                    )

                st.download_button(
                    "Download verified evidence package",
                    data=buffer.getvalue(),
                    file_name="cloudledger-evidence.zip",
                    mime="application/zip",
                    type="primary"
                )

                st.caption(
                    "Communicate these fingerprints "
                    "through a separate trusted channel."
                )

                st.write("Public-key fingerprint")

                st.code(
                    hashlib.sha256(
                        public_bytes
                    ).hexdigest()
                )

                st.write("Checkpoint fingerprint")

                st.code(
                    hashlib.sha256(
                        cp_bytes
                    ).hexdigest()
                )

            else:

                st.warning(
                    "Verified package export is unavailable "
                    "until evidence is fully checkpointed "
                    "and integrity verification succeeds."
                )

        except Exception as error:

            st.error(
                f"Package verification failed: {error}"
            )


st.divider()

st.caption(
    "CloudLedger | Cloud Security & Digital Forensics "
    "| Academic Research Prototype"
)
