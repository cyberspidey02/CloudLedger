
const encoder = new TextEncoder();

export const GENESIS_HASH = "0".repeat(64);

export async function sha256(value) {
    const data = encoder.encode(value);

    const digest = await crypto.subtle.digest(
        "SHA-256",
        data
    );

    return Array.from(new Uint8Array(digest))
        .map(byte => byte.toString(16).padStart(2, "0"))
        .join("");
}


export async function calculateRecordHash(record) {
    const hashInput = [
        "CloudLedger:v1",
        record.ledger_id,
        String(record.sequence),
        record.event_id,
        record.received_at,
        record.previous_hash,
        record.payload_json
    ].join("\n");

    return await sha256(hashInput);
}


export async function appendEvent(db, payload) {

    const metadata = await db.prepare(`
        SELECT ledger_id
        FROM ledger_metadata
        WHERE id = 1
    `).first();

    if (!metadata) {
        throw new Error("Ledger identity missing");
    }

    const eventId = crypto.randomUUID();
    const receivedAt = new Date().toISOString();
    const payloadJson = JSON.stringify(payload);

    const maxAttempts = 8;

    for (let attempt = 0; attempt < maxAttempts; attempt++) {

        const latest = await db.prepare(`
            SELECT sequence, record_hash
            FROM ledger_events
            ORDER BY sequence DESC
            LIMIT 1
        `).first();

        const previousSequence =
            latest ? latest.sequence : 0;

        const previousHash =
            latest ? latest.record_hash : GENESIS_HASH;

        const record = {
            ledger_id: metadata.ledger_id,
            sequence: previousSequence + 1,
            event_id: eventId,
            received_at: receivedAt,
            payload_json: payloadJson,
            previous_hash: previousHash
        };

        record.record_hash =
            await calculateRecordHash(record);

        const result = await db.prepare(`
            INSERT INTO ledger_events (
                sequence,
                ledger_id,
                event_id,
                received_at,
                payload_json,
                previous_hash,
                record_hash
            )
            SELECT ?, ?, ?, ?, ?, ?, ?
            WHERE COALESCE(
                (
                    SELECT sequence
                    FROM ledger_events
                    ORDER BY sequence DESC
                    LIMIT 1
                ), 0
            ) = ?
            AND COALESCE(
                (
                    SELECT record_hash
                    FROM ledger_events
                    ORDER BY sequence DESC
                    LIMIT 1
                ), ?
            ) = ?
        `).bind(
            record.sequence,
            record.ledger_id,
            record.event_id,
            record.received_at,
            record.payload_json,
            record.previous_hash,
            record.record_hash,
            previousSequence,
            GENESIS_HASH,
            previousHash
        ).run();

        if (!result.success) {
            throw new Error("Ledger write failed");
        }

        if (result.meta.changes === 1) {
            return record;
        }

        // Another request changed the ledger head.
        // Retry using the latest committed record.
    }

    const error = new Error("LEDGER_BUSY");
    throw error;
}


export async function readEvents(db, after, limit) {

    const metadata = await db.prepare(`
        SELECT ledger_id
        FROM ledger_metadata
        WHERE id = 1
    `).first();

    if (!metadata) {
        throw new Error("Ledger identity missing");
    }

    const { results } = await db.prepare(`
        SELECT sequence,
               ledger_id,
               event_id,
               received_at,
               payload_json,
               previous_hash,
               record_hash
        FROM ledger_events
        WHERE sequence > ?
        ORDER BY sequence ASC
        LIMIT ?
    `).bind(after, limit).all();

    return {
        status: "SUCCESS",
        ledger_id: metadata.ledger_id,
        count: results.length,
        next_after: results.length
            ? results[results.length - 1].sequence
            : after,
        events: results
    };
}
