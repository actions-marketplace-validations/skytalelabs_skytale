#include "snapshot_ledger.h"

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "json_walk.h"
#include "snapshot_body.h"

/* Room for any string member the check compares: ids, hashes, provenance. */
#define LEDGER_FIELD_CAP 128

/* The sentence, defined once for all three readouts. */
#define LEDGER_MISS \
    "Snapshot unpublished: no signed record of this index was found in the " \
    "public ledger at " SNAPSHOT_LEDGER_BASE ", so this answer has no " \
    "independent reference."

static const char LEDGER_MISS_PLAIN[] = "\n\n" LEDGER_MISS;
static const char LEDGER_MISS_ESCAPED[] = "\\n\\n" LEDGER_MISS;

void snapshot_ledger_url(const char *snapshot_id, int sig, char *out, size_t out_len) {
    out[0] = '\0';
    /* The same id check the /snapshot parser applies. */
    if (!snapshot_body_id_ok(snapshot_id)) return;
    (void)snprintf(out, out_len, "%s/%s.json%s", SNAPSHOT_LEDGER_BASE, snapshot_id,
                   sig ? ".sig" : "");
}

int snapshot_ledger_signature_ok(const SnapshotLedgerDoc *doc, const char *pem) {
    if (!doc->record || !doc->sig || !doc->sig_len) return 0;
    /* A failed allocation (OOM only) reads back as a key that does not parse. */
    BIO *bio = BIO_new_mem_buf(pem, -1);
    EVP_PKEY *key = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
    BIO_free(bio);
    if (!key) return 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int ok = EVP_DigestVerifyInit(ctx, NULL, EVP_sha384(), NULL, key) == 1 &&
             EVP_DigestVerify(ctx, doc->sig, doc->sig_len,
                              (const unsigned char *)doc->record, doc->record_len) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
    return ok;
}

/* 1 when the record's string member `name` is exactly `want`. */
static int record_names(const SnapshotLedgerDoc *doc, const char *name, const char *want) {
    const JsonStr record = {doc->record, doc->record_len};
    JsonStr value;
    char got[LEDGER_FIELD_CAP];
    if (!want || !*want) return 0;
    if (!json_walk_find(record, name, &value)) return 0;
    if (!json_walk_string(value, got, sizeof(got))) return 0;
    return strcmp(got, want) == 0;
}

SnapshotLedgerVerdict snapshot_ledger_judge(const SnapshotLedgerDoc *doc,
                                            const char *snapshot_id,
                                            const char *snapshot_hash, const char *pem) {
    if (snapshot_ledger_signature_ok(doc, pem) &&
        record_names(doc, "snapshot_id", snapshot_id) &&
        record_names(doc, "snapshot_hash", snapshot_hash))
        return SNAPSHOT_LEDGER_PUBLISHED;
    return SNAPSHOT_LEDGER_UNPUBLISHED;
}

SnapshotLedgerVerdict snapshot_ledger_check(const SnapshotLedgerDeps *deps,
                                            const char *snapshot_id,
                                            const char *snapshot_hash) {
    char record_url[SNAPSHOT_LEDGER_URL_CAP], sig_url[SNAPSHOT_LEDGER_URL_CAP];
    snapshot_ledger_url(snapshot_id, 0, record_url, sizeof(record_url));
    snapshot_ledger_url(snapshot_id, 1, sig_url, sizeof(sig_url));
    if (!record_url[0]) return SNAPSHOT_LEDGER_UNCHECKED;
    uint8_t *record = NULL, *sig = NULL;
    size_t record_len = 0, sig_len = 0;
    SnapshotLedgerVerdict verdict = SNAPSHOT_LEDGER_UNPUBLISHED;
    if (deps->fetch(deps->ctx, record_url, &record, &record_len) == 0 &&
        deps->fetch(deps->ctx, sig_url, &sig, &sig_len) == 0) {
        const SnapshotLedgerDoc doc = {(const char *)record, record_len, sig, sig_len};
        verdict = snapshot_ledger_judge(&doc, snapshot_id, snapshot_hash, deps->pubkey_pem);
    }
    free(record);
    free(sig);
    return verdict;
}

const char *snapshot_ledger_note(SnapshotLedgerVerdict verdict) {
    return verdict == SNAPSHOT_LEDGER_UNPUBLISHED ? LEDGER_MISS_PLAIN : NULL;
}

const char *snapshot_ledger_note_escaped(SnapshotLedgerVerdict verdict) {
    return verdict == SNAPSHOT_LEDGER_UNPUBLISHED ? LEDGER_MISS_ESCAPED : NULL;
}

const char *snapshot_ledger_note_sentence(SnapshotLedgerVerdict verdict) {
    return verdict == SNAPSHOT_LEDGER_UNPUBLISHED ? LEDGER_MISS : NULL;
}

const char *snapshot_ledger_status(SnapshotLedgerVerdict verdict) {
    if (verdict == SNAPSHOT_LEDGER_PUBLISHED) return "published and signed";
    if (verdict == SNAPSHOT_LEDGER_UNPUBLISHED) return "unpublished";
    return "not checked";
}
