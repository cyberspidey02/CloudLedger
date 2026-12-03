
CREATE TABLE IF NOT EXISTS setup_probe (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    probe_value TEXT NOT NULL
);

INSERT OR IGNORE INTO setup_probe (id, probe_value)
VALUES (1, 'CLOUDLEDGER_CONNECTED');
