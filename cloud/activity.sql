
CREATE TABLE IF NOT EXISTS activity_logs (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    received_at TEXT NOT NULL,
    payload_json TEXT NOT NULL
        CHECK (json_valid(payload_json))
);
