
import {
    appendEvent,
    readEvents
} from "./ledger.js";

const encoder = new TextEncoder();

function json(data, status = 200) {
    return Response.json(data, {
        status,
        headers: {
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff"
        }
    });
}


function isAuthorized(request, env) {
    const secret = env.CLOUDLEDGER_API_KEY;

    if (!secret) {
        return false;
    }

    const authorization =
        request.headers.get("Authorization") || "";

    const expected =
        encoder.encode(`Bearer ${secret}`);

    const provided =
        encoder.encode(authorization);

    if (expected.length !== provided.length) {
        return false;
    }

    return crypto.subtle.timingSafeEqual(
        expected,
        provided
    );
}


function validText(value) {
    return (
        typeof value === "string" &&
        value.trim().length > 0 &&
        value.length <= 256
    );
}


async function readLimitedBody(request) {

    if (!request.body) {
        return null;
    }

    const reader = request.body.getReader();

    const decoder = new TextDecoder("utf-8", {
        fatal: true
    });

    let size = 0;
    let text = "";

    while (true) {

        const { done, value } = await reader.read();

        if (done) {
            break;
        }

        size += value.byteLength;

        if (size > 16384) {
            await reader.cancel();
            throw new Error("PAYLOAD_TOO_LARGE");
        }

        text += decoder.decode(value, {
            stream: true
        });
    }

    text += decoder.decode();

    return JSON.parse(text);
}


export default {

    async fetch(request, env) {

        const url = new URL(request.url);

        try {

            // Application information
            if (
                url.pathname === "/" &&
                request.method === "GET"
            ) {
                return json({
                    project: "CloudLedger",
                    description:
                        "Cloud Forensic Evidence System",
                    version: "0.3.0",
                    status: "ONLINE",
                    hash_algorithm: "SHA-256",
                    hash_format: "CloudLedger:v1",
                    health_endpoint: "/health"
                });
            }


            // Database health check
            if (
                url.pathname === "/health" &&
                request.method === "GET"
            ) {

                const result = await env.DB.prepare(`
                    SELECT probe_value
                    FROM setup_probe
                    WHERE id = ?
                `).bind(1).first();

                if (!result) {
                    return json({
                        database: "CHECK_FAILED"
                    }, 503);
                }

                return json({
                    project: "CloudLedger",
                    worker: "ONLINE",
                    database: "CONNECTED",
                    probe: result.probe_value
                });
            }


            // Check endpoint
            if (url.pathname !== "/events") {
                return json({
                    error: "Endpoint not found"
                }, 404);
            }


            // Authentication
            if (!env.CLOUDLEDGER_API_KEY) {
                return json({
                    error: "Authentication unavailable"
                }, 503);
            }

            if (!isAuthorized(request, env)) {
                return json({
                    error: "Unauthorized access"
                }, 401);
            }


            // Create protected activity record
            if (request.method === "POST") {

                const contentType =
                    request.headers.get("Content-Type")
                    || "";

                if (
                    contentType.split(";")[0].trim()
                        .toLowerCase() !== "application/json"
                ) {
                    return json({
                        error: "Expected application/json"
                    }, 415);
                }

                let body;

                try {
                    body = await readLimitedBody(request);

                } catch (error) {

                    if (
                        error.message === "PAYLOAD_TOO_LARGE"
                    ) {
                        return json({
                            error: "Maximum payload is 16 KiB"
                        }, 413);
                    }

                    return json({
                        error: "Invalid JSON"
                    }, 400);
                }


                if (
                    !body ||
                    typeof body !== "object" ||
                    Array.isArray(body) ||
                    !validText(body.actor) ||
                    !validText(body.action) ||
                    !validText(body.resource)
                ) {
                    return json({
                        error:
                            "Valid actor, action and resource are required"
                    }, 400);
                }


                const details = body.details ?? {};

                if (
                    typeof details !== "object" ||
                    Array.isArray(details)
                ) {
                    return json({
                        error: "Details must be a JSON object"
                    }, 400);
                }


                const payload = {
                    actor: body.actor,
                    action: body.action,
                    resource: body.resource,
                    details: details
                };


                const record = await appendEvent(
                    env.DB,
                    payload
                );


                return json({
                    status: "RECORDED",
                    ledger_id: record.ledger_id,
                    sequence: record.sequence,
                    event_id: record.event_id,
                    received_at: record.received_at,
                    payload: payload,
                    previous_hash: record.previous_hash,
                    record_hash: record.record_hash
                }, 201);
            }


            // Retrieve protected records
            if (request.method === "GET") {

                const after = Number(
                    url.searchParams.get("after") ?? "0"
                );

                const limit = Number(
                    url.searchParams.get("limit") ?? "50"
                );

                if (
                    !Number.isSafeInteger(after) ||
                    after < 0 ||
                    !Number.isSafeInteger(limit) ||
                    limit < 1 ||
                    limit > 100
                ) {
                    return json({
                        error: "Invalid pagination parameters"
                    }, 400);
                }

                const records = await readEvents(
                    env.DB,
                    after,
                    limit
                );

                return json(records);
            }


            return json({
                error: "Method not allowed"
            }, 405);


        } catch (error) {

            if (error.message === "LEDGER_BUSY") {
                return json({
                    error: "Ledger busy. Please retry."
                }, 503);
            }

            console.error(
                "CloudLedger operation failed:",
                error.message
            );

            return json({
                error: "Internal server error"
            }, 500);
        }
    }
};
