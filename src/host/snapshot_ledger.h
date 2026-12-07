/* Checks the server's snapshot claim against a signed record in the public
 * ledger, verified with a compiled-in public key (snapshot_pubkey.h). Runs
 * once per session. UNPUBLISHED adds a sentence to every answer; no verdict
 * blocks an audit. */
#ifndef SKYTALE_SNAPSHOT_LEDGER_H
#define SKYTALE_SNAPSHOT_LEDGER_H

#include <stddef.h>
#include <stdint.h>

#include "client_product.h"

/* A constant, so the ledger cannot be repointed. */
#define SNAPSHOT_LEDGER_BASE SKYTALE_SITE_ORIGIN "/releases/skytale-snapshots"
#define SNAPSHOT_LEDGER_URL_CAP 256

typedef enum {
    SNAPSHOT_LEDGER_UNCHECKED = 0,   /* no snapshot yet, or offline */
    SNAPSHOT_LEDGER_PUBLISHED = 1,
    SNAPSHOT_LEDGER_UNPUBLISHED = 2, /* absent, unsigned, or naming another index */
} SnapshotLedgerVerdict;

/* One fetched record and its detached signature. */
typedef struct {
    const char *record;
    size_t record_len;
    const uint8_t *sig;
    size_t sig_len;
} SnapshotLedgerDoc;

/* <base>/<snapshot_id>.json, plus ".sig" when `sig`. Empty when the
 * server-supplied id is not a valid record name. */
void snapshot_ledger_url(const char *snapshot_id, int sig, char *out, size_t out_len);

/* 1 when `doc->sig` is an RSA/SHA-256 signature over `doc->record` under
 * the PEM public key `pem`. */
int snapshot_ledger_signature_ok(const SnapshotLedgerDoc *doc, const char *pem);

/* PUBLISHED when the signature verifies AND the record names this
 * snapshot id with this snapshot hash; UNPUBLISHED otherwise. */
SnapshotLedgerVerdict snapshot_ledger_judge(const SnapshotLedgerDoc *doc,
                                            const char *snapshot_id,
                                            const char *snapshot_hash, const char *pem);

/* One GET: 0 with the caller-freed body in *body, else -1. */
typedef int (*SnapshotLedgerFetch)(void *ctx, const char *url, uint8_t **body, size_t *len);

typedef struct {
    SnapshotLedgerFetch fetch;
    void *ctx;
    const char *pubkey_pem;    /* SKYTALE_SNAPSHOT_PUBKEY_PEM in the shipped client */
} SnapshotLedgerDeps;

/* Fetch and judge this snapshot's record; UNCHECKED with no snapshot id. */
SnapshotLedgerVerdict snapshot_ledger_check(const SnapshotLedgerDeps *deps,
                                            const char *snapshot_id,
                                            const char *snapshot_hash);

/* What the user is told, or NULL: plain for a terminal, escaped for a tool
 * reply's text, and bare (needing no escaping) for inside a document. */
const char *snapshot_ledger_note(SnapshotLedgerVerdict verdict);
const char *snapshot_ledger_note_escaped(SnapshotLedgerVerdict verdict);
const char *snapshot_ledger_note_sentence(SnapshotLedgerVerdict verdict);

/* The verdict as the info tool prints it, for all three. */
const char *snapshot_ledger_status(SnapshotLedgerVerdict verdict);

#endif /* SKYTALE_SNAPSHOT_LEDGER_H */
