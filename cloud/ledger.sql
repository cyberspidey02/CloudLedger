
CREATE TABLE IF NOT EXISTS ledger_metadata (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    ledger_id TEXT NOT NULL UNIQUE
);

INSERT OR IGNORE INTO ledger_metadata (id, ledger_id)
VALUES (1, lower(hex(randomblob(16))));


CREATE TABLE IF NOT EXISTS ledger_events (
    sequence INTEGER PRIMARY KEY
        CHECK (sequence > 0),

    ledger_id TEXT NOT NULL,

    event_id TEXT NOT NULL UNIQUE,

    received_at TEXT NOT NULL,

    payload_json TEXT NOT NULL
        CHECK (json_valid(payload_json)),

    previous_hash TEXT NOT NULL
        CHECK (length(previous_hash) = 64),

    record_hash TEXT NOT NULL UNIQUE
        CHECK (length(record_hash) = 64),

    FOREIGN KEY (ledger_id)
        REFERENCES ledger_metadata(ledger_id)
);
