# CloudLedger

**Tamper-Evident Cloud Logging and Digital Forensics**

CloudLedger is a cloud security and digital forensics prototype that records application activities, protects their history using SHA-256 hash chaining and Ed25519-signed checkpoints, and helps investigators identify evidence manipulation. It uses Cloudflare Workers and D1 for cloud operations and a local Python investigation engine for independent verification.

Developed as an individual MSc Cyber Security academic project.

`Python` · `JavaScript` · `Cloudflare Workers` · `D1` · `Streamlit` · `SHA-256` · `Ed25519`

## Problem statement

Cloud activity logs can be important evidence during a security investigation. A privileged user may be able to modify or remove records from a database. Even an ordinary hash chain can appear consistent if someone changes the history and recalculates the subsequent hashes.

CloudLedger addresses this problem by maintaining a digitally signed reference of the trusted record history outside the cloud database. Investigators can compare acquired evidence against this reference and identify affected or missing records.

The contribution is a practical integration and evaluation of existing cryptographic techniques, not a new cryptographic algorithm or a replacement for every cloud-native logging service.

## Features

- Authenticated REST API for recording and retrieving custom application activity.
- Runtime SHA-256 file fingerprinting and cryptographically linked cloud records.
- Ed25519-signed checkpoints stored independently of the cloud database.
- Record-level investigation of modified, missing, invalidly inserted and rewritten evidence.
- Interactive Streamlit dashboard with integrity status and forensic findings.
- JSON investigation reports and portable evidence export.
- Standalone offline verification using trusted public information.
- Sequential and concurrent cloud API workload tests.

## System architecture

```mermaid
flowchart TD
    A[Streamlit dashboard] -->|Authenticated HTTPS requests| B[Cloudflare Worker]
    B -->|SHA-256 linked records| C[(Cloudflare D1)]
    C -->|Evidence acquisition through API| D[Local forensic engine]
    E[Local signing utility] -->|Ed25519 signed checkpoint| D
    D --> F[Record-level findings and reports]
    D --> G[Portable evidence package]
    G --> H[Standalone offline verifier]
    I[Independently trusted fingerprints] --> H
```

The cloud stores the activity metadata and record hashes. The signing key remains on the investigator's local machine, outside the cloud trust boundary. When a file is selected in the dashboard, the file bytes are hashed locally; the file fingerprint and metadata, not the original file contents, are submitted to the cloud.

## How integrity verification works

Each record contains a ledger identifier, sequence number, event identifier, cloud receipt timestamp, JSON activity payload, previous hash and record hash.

The implemented hash format is `CloudLedger:v1`. The protected fields are joined with newline characters, encoded as UTF-8 and hashed with SHA-256. The first record uses a previous hash of 64 zeros.

```text
Record 1              Record 2              Record 3
Previous: 0...0       Previous: H1          Previous: H2
Hash: H1       -----> Hash: H2       -----> Hash: H3
```

A signed checkpoint preserves the trusted ledger identity, record fingerprints and head hash. Verification recalculates record hashes, checks the chain and compares the evidence with the signed history.

If a record is changed and subsequent hashes are recalculated, chain-only verification may pass. CloudLedger can still reject the rewritten history when it differs from a trusted checkpoint created before the change.

| Dashboard status | Meaning |
| --- | --- |
| VERIFIED | Evidence matches the trusted signed history. |
| PARTIALLY VERIFIED | Additional records are present beyond the trusted checkpoint. |
| INTEGRITY VIOLATION | One or more integrity checks failed. |

A valid signature protects the signed content; it does not establish that the original activity claim was truthful.

## Dashboard modules

| Module | Function |
| --- | --- |
| Overview | Evidence counts, verification status and investigation summary. |
| Live Cloud Activity | Submit custom events and calculate fingerprints of new files. |
| Cryptographic Ledger | Inspect sequences, activity metadata and linked hashes. |
| Forensic Investigation | Analyze live evidence or an imported JSON export. |
| Trusted Checkpoints | Inspect signed history and verification fingerprints. |
| Evidence Export | Export evidence for independent examination. |

## Technology stack

| Component | Technology |
| --- | --- |
| Cloud execution | Cloudflare Workers, JavaScript |
| Cloud storage | Cloudflare D1, SQL |
| Forensic engine | Python, hashlib, cryptography |
| Dashboard | Streamlit |
| Cryptography | SHA-256, Ed25519 |
| Communication | REST, HTTPS, JSON, requests |
| Development | VS Code, PowerShell, Node.js, Wrangler |

## Repository structure

```text
CloudLedger/
├── .streamlit/
│   └── config.toml
├── cloud/
│   ├── src/
│   │   ├── index.js
│   │   └── ledger.js
│   ├── schema.sql
│   ├── activity.sql
│   ├── ledger.sql
│   ├── package.json
│   ├── package-lock.json
│   └── wrangler.jsonc.example
├── dashboard/
│   └── app.py
├── forensic/
│   ├── checkpoint.py
│   └── investigator.py
├── verifier/
│   ├── offline_verify.py
│   └── requirements.txt
├── tests/
│   ├── verify_chain.py
│   ├── checkpoint_cases.py
│   └── benchmark.py
├── evidence/                 # Local, ignored evidence files
├── checkpoints/              # Local, ignored working files
├── reports/                  # Local, ignored reports
├── requirements.txt
├── SECURITY.md
└── README.md
```

## Getting started

The public source release does not contain an active Worker address, database ID, API key, private signing key or original evidence. Configure your own resources for cloud functionality.

The original evaluation used Windows, Python 3.14 and Node.js 22. Commands below are for PowerShell, starting in the repository root.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip check
```

Choose either the offline synthetic demonstration or a fresh cloud deployment. Do not use the same trusted checkpoint for two unrelated ledgers.

### Option A: Local forensic demonstration (no cloud account required)

Clear inherited cloud credentials in the demonstration terminal:

```powershell
Remove-Item Env:CLOUDLEDGER_API_KEY -ErrorAction SilentlyContinue
Remove-Item Env:CLOUDLEDGER_API_URL -ErrorAction SilentlyContinue
```

Create a small synthetic dataset. This example uses the same record format as the verifier and generates a fresh ledger identity. It does not use cloud data or credentials. Run once from the repository root; it refuses to overwrite its existing fixtures.

```powershell
@'
import copy
import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

out = Path("evidence")
out.mkdir(exist_ok=True)
original = out / "ledger-checkpoint-original.json"
modified = out / "ledger-demo-modified.json"
if original.exists() or modified.exists():
    raise SystemExit("Demo files already exist; use the existing fixtures.")

ledger_id = uuid.uuid4().hex
previous = "0" * 64
records = []
for i in range(1, 6):
    sample = f"Synthetic demo file {i}".encode("utf-8")
    payload = {
        "actor": "demo-investigator",
        "action": "FILE_HASH_COMPUTED",
        "resource": f"demo-file-{i}.txt",
        "details": {
            "sha256": hashlib.sha256(sample).hexdigest(),
            "algorithm": "SHA-256",
            "size_bytes": len(sample)
        }
    }
    record = {
        "ledger_id": ledger_id,
        "sequence": i,
        "event_id": str(uuid.uuid4()),
        "received_at": datetime.now(timezone.utc).isoformat(),
        "previous_hash": previous,
        "payload_json": json.dumps(payload, separators=(",", ":"))
    }
    fields = ["CloudLedger:v1", ledger_id, str(i), record["event_id"],
              record["received_at"], previous, record["payload_json"]]
    record["record_hash"] = hashlib.sha256("\n".join(fields).encode("utf-8")).hexdigest()
    previous = record["record_hash"]
    records.append(record)

export = [{"success": True, "results": records}]
tampered = copy.deepcopy(export)
payload = json.loads(tampered[0]["results"][1]["payload_json"])
payload["action"] = "TAMPERED_ACTIVITY"
tampered[0]["results"][1]["payload_json"] = json.dumps(payload, separators=(",", ":"))
original.write_text(json.dumps(export, indent=2), encoding="utf-8")
modified.write_text(json.dumps(tampered, indent=2), encoding="utf-8")
print("Created two synthetic evidence exports.")
'@ | .\.venv\Scripts\python.exe -
```

Verify both exports:

```powershell
.\.venv\Scripts\python.exe tests/verify_chain.py evidence/ledger-checkpoint-original.json
.\.venv\Scripts\python.exe tests/verify_chain.py evidence/ledger-demo-modified.json
```

Expected: the first command verifies five records; the second reports a hash mismatch in record 2 and exits unsuccessfully. The latter is the intended result of the tampering test.

**Signing setup:** this release uses `%LOCALAPPDATA%\CloudLedger-GitHub\trust` for its signing identity. Check that the directory is not already in use by another case before initializing. Use a separate Windows user profile for an entirely independent test environment. Do not overwrite existing signing keys or checkpoints.

For a fresh trust directory, initialize an Ed25519 key pair and choose a unique passphrase of at least 12 characters:

```powershell
Test-Path "$env:LOCALAPPDATA\CloudLedger-GitHub\trust"
```

Only if the preceding check returns `False`, run:

```powershell
.\.venv\Scripts\python.exe forensic/checkpoint.py init
```

For this new synthetic ledger, sign and verify the original fixture. If a checkpoint already exists, do not replace it with a different ledger's history.

```powershell
.\.venv\Scripts\python.exe forensic/checkpoint.py sign evidence/ledger-checkpoint-original.json
.\.venv\Scripts\python.exe forensic/checkpoint.py verify evidence/ledger-checkpoint-original.json
.\.venv\Scripts\python.exe tests/checkpoint_cases.py
```

The last command generates rewritten and truncated evidence copies and tests rejection of a modified checkpoint signature. The rewritten and truncated copies may pass chain-only verification; checkpoint verification should reject them.

```powershell
.\.venv\Scripts\python.exe forensic/checkpoint.py verify evidence/ledger-rewritten.json
.\.venv\Scripts\python.exe forensic/checkpoint.py verify evidence/ledger-truncated.json
```

Start the dashboard:

```powershell
.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py --server.port 8502
```

Open `http://127.0.0.1:8502`. Select **Forensic Investigation → Upload evidence JSON** and compare the original and modified synthetic fixtures. Cloud connection is intentionally unavailable in this mode.

### Option B: Configure an authorized cloud deployment

Use your own Cloudflare account and a new Worker and D1 database. This is the deployment outline based on the original prototype; the sanitized release has not been independently redeployed end-to-end. Review the included configuration and CLI help. Use a separate Windows profile or an otherwise isolated trust environment if Option A already has a signed ledger.

From the repository root:

```powershell
cd cloud
npm.cmd ci
npx.cmd wrangler login
npx.cmd wrangler d1 create cloudledger-db-demo
Copy-Item wrangler.jsonc.example wrangler.jsonc
code wrangler.jsonc
```

Edit the copied configuration using the newly created database ID and database name. Choose a unique Worker name that does not point to an existing application. Preserve the `DB` binding and review the compatibility date. The live configuration is excluded from Git.

After confirming that the target is your **new test database**, apply the schemas in order. Substitute your actual new database name if different:

```powershell
npx.cmd wrangler d1 execute cloudledger-db-demo --remote --file=./schema.sql
npx.cmd wrangler d1 execute cloudledger-db-demo --remote --file=./activity.sql
npx.cmd wrangler d1 execute cloudledger-db-demo --remote --file=./ledger.sql
```

Deploy only to the new Worker and immediately configure a fresh secret. Do not submit evidence or rely on the deployment until authentication is configured and tested.

```powershell
npx.cmd wrangler deploy
$bytes = New-Object byte[] 32
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($bytes)
$rng.Dispose()
$env:CLOUDLEDGER_API_KEY = [BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant()
$env:CLOUDLEDGER_API_KEY | npx.cmd wrangler secret put CLOUDLEDGER_API_KEY
$env:CLOUDLEDGER_API_URL = Read-Host 'Enter your new Worker HTTPS URL'
$env:CLOUDLEDGER_API_URL = $env:CLOUDLEDGER_API_URL.TrimEnd('/')
```

Use the new HTTPS `workers.dev` address required by the release dashboard's URL validation. Verify the health endpoint and check that unauthenticated access to `/events` is rejected before using the service.

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Invoke-RestMethod "$env:CLOUDLEDGER_API_URL/health"
$headers = @{ Authorization = "Bearer $env:CLOUDLEDGER_API_KEY" }
Invoke-RestMethod "$env:CLOUDLEDGER_API_URL/events?after=0&limit=100" -Headers $headers
cd ..
.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py --server.port 8502
```

Open the dashboard, connect to your new Worker and submit harmless sample activities. Initialize a fresh signing identity for that ledger only, following the trust-directory precautions in Option A. In a second terminal, acquire an ordered export of your new database (replace the example database name if necessary):

```powershell
cd cloud
npx.cmd wrangler d1 execute cloudledger-db-demo --remote --json --command="SELECT * FROM ledger_events ORDER BY sequence;" | Out-File ..\evidence\cloud-demo.json -Encoding utf8
cd ..
.\.venv\Scripts\python.exe tests/verify_chain.py evidence/cloud-demo.json
```

Review the actual records and sign only if the chain is valid and the evidence is the intended baseline. For a later renewal, verify the existing signed history and review the new events before signing again.

```powershell
.\.venv\Scripts\python.exe forensic/checkpoint.py sign evidence/cloud-demo.json
.\.venv\Scripts\python.exe forensic/checkpoint.py verify evidence/cloud-demo.json
```

Refresh the dashboard to inspect the verified history. Use copies of evidence for tampering tests, never a live evidence database.

## API endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/` | Application metadata |
| GET | `/health` | Worker and database connectivity |
| POST | `/events` | Record a new activity |
| GET | `/events?after=0&limit=100` | Retrieve activity records |

The activity endpoints require a bearer API key. The shared API key authorizes requests; it does not independently authenticate the actor named in an event.

## Independent offline verification

A verified evidence package contains `evidence.json`, `checkpoint.json` and `public_key.pem`. Extract the package locally. Obtain the expected SHA-256 fingerprints of the public key and checkpoint through a trusted channel separate from the package itself.

From the repository root, supply the extracted directory and trusted values:

```powershell
$package = Read-Host 'Extracted evidence package directory'
$fingerprint = Read-Host 'Trusted public-key SHA-256 fingerprint'
$checkpointDigest = Read-Host 'Trusted checkpoint SHA-256 fingerprint'
.\.venv\Scripts\python.exe verifier/offline_verify.py "$package" --fingerprint $fingerprint --checkpoint-sha256 $checkpointDigest
```

A successful verification ends with `RESULT: EVIDENCE INTEGRITY VERIFIED`. The verifier requires no original cloud credentials or private signing key. A network connection is not required after dependencies and the evidence package are available.

## Experimental results

The following measurements come from the original academic prototype, not a new cloud deployment of this public release.

| Metric | Result |
| --- | ---: |
| Signed records independently verified | 55/55 |
| Final integrity violations | 0 |
| Tested tampered datasets detected | 5/5 |
| Successful API acknowledgements | 49/50 |
| API acknowledgement rate | 98% |
| Maximum concurrent clients in evaluation | 4 |
| Additional paid-service expenditure | None reported |

| Security experiment | Result |
| --- | --- |
| Record modification | Detected |
| Record deletion | Detected |
| Invalid record insertion | Detected |
| Rewritten hash history | Detected against signed checkpoint |
| Final-record truncation | Detected against signed checkpoint |

Some original test fixtures contained cumulative changes. One concurrent request was not successfully acknowledged; its cause and complete persistence reconciliation were not established. These are small controlled experiments, not a guarantee of universal detection accuracy, zero event loss or production-scale performance.

The public copy has been checked for Python and JavaScript syntax and local dashboard startup. The project owner reports completing local synthetic evidence and checkpoint tests. A fresh independent cloud deployment remains unverified.

## Security and privacy

- Never commit API keys, Cloudflare tokens, signing keys, passphrases, real evidence, checkpoints or live Wrangler configuration.
- Retain trusted fingerprints independently of the evidence package. Do not trust a replacement key merely because it accompanies an export.
- Use only accounts and datasets you control or are explicitly authorized to examine.
- The benchmark script submits real events. Review its target guard and set `CLOUDLEDGER_BENCHMARK_ALLOWED_URL` to your explicitly authorized test Worker URL before use. Do not run it on a production ledger.
- See [SECURITY.md](SECURITY.md) for additional trust assumptions and reporting guidance.

## Limitations and future scope

CloudLedger is tamper-evident, not tamper-proof. The signed checkpoint must predate the alteration, and the signing environment must remain trusted. New events outside a checkpoint are not independently signed yet. The prototype does not recover deleted records, establish original event truth, guarantee atomic cloud snapshots or automatically collect every provider audit log.

Potential extensions include individual investigator authentication, native cloud audit-log ingestion, external checkpoint anchoring, automated acquisition, AWS/Azure connectors and larger-scale workload evaluation.

## Documentation

- [Cloudflare Workers](https://developers.cloudflare.com/workers/)
- [Cloudflare D1](https://developers.cloudflare.com/d1/)
- [Python cryptography](https://cryptography.io/)
- [Streamlit](https://docs.streamlit.io/)

## License

No open-source license is asserted in this README. The repository owner should select license terms after checking university and third-party requirements.
