/*
 * The self-update script the client writes and runs: download, sha384 and
 * signature check, version gate, startup check, install. The release base
 * and signing key are parameters. The script uses curl; this header has no
 * network symbols.
 */
#ifndef SKYTALE_UPDATE_SCRIPT_H
#define SKYTALE_UPDATE_SCRIPT_H

#include <stdio.h>

#include "release_pubkey.h"
#include "self_update.h"
#include "update_spec_policy.h"


/* Refuse a tarball that does not match the published sha384. The checksum
 * goes to a file so curl's own exit status is checked. */
#define SKYTALE_UPDATE_FETCH \
    "curl -fsSL \"$URL\" -o \"$DL\"\n" \
    "curl -fsSL \"$URL.sha384\" -o \"$DL.sha384\" || { rm -f \"$DL\"; exit 1; }\n" \
    "[ -s \"$DL.sha384\" ] || { rm -f \"$DL\" \"$DL.sha384\"; exit 1; }\n" \
    "SHA=$(awk '{print $1}' \"$DL.sha384\")\n" \
    "[ -n \"$SHA\" ] || { rm -f \"$DL\" \"$DL.sha384\"; exit 1; }\n" \
    "ACTUAL=$(shasum -a 384 \"$DL\" 2>/dev/null | awk '{print $1}' || sha384sum \"$DL\" | awk '{print $1}')\n" \
    "[ -n \"$ACTUAL\" ] || { rm -f \"$DL\" \"$DL.sha384\"; exit 1; }\n" \
    "[ \"$ACTUAL\" = \"$SHA\" ] || { rm -f \"$DL\" \"$DL.sha384\"; exit 1; }\n" \
    "rm -f \"$DL.sha384\"\n"

/* Verify the tarball against the compiled-in release key (release_pubkey.h),
 * since the sha384 shares the tarball's host. Fails closed without
 * openssl(1). The %s is the PEM, ending in a newline. */
#define SKYTALE_UPDATE_VERIFY \
    "command -v openssl >/dev/null 2>&1 || { log 'no openssl: cannot verify the release'; rm -f \"$DL\"; exit 1; }\n" \
    "cat > \"$DL.pub\" <<'SKYTALE_RELEASE_PUBKEY'\n" \
    "%s" \
    "SKYTALE_RELEASE_PUBKEY\n" \
    "curl -fsSL \"$URL.sig384\" -o \"$DL.sig\" || { log 'no signature published'; rm -f \"$DL\" \"$DL.sig\" \"$DL.pub\"; exit 1; }\n" \
    "[ -s \"$DL.sig\" ] || { log 'empty signature'; rm -f \"$DL\" \"$DL.sig\" \"$DL.pub\"; exit 1; }\n" \
    "openssl dgst -sha384 -verify \"$DL.pub\" -signature \"$DL.sig\" \"$DL\" >/dev/null 2>&1 || { log 'signature does not match the release key'; rm -f \"$DL\" \"$DL.sig\" \"$DL.pub\"; exit 1; }\n" \
    "rm -f \"$DL.sig\" \"$DL.pub\"\n"

/* The second signature, ML-DSA-87 (CNSA 2.0, release_mldsa_pubkey.h),
 * checked by the installed binary: its OpenSSL can read an ML-DSA key and
 * macOS's openssl(1) cannot. A release carrying only the RSA one installs
 * nowhere. */
#define SKYTALE_UPDATE_VERIFY_MLDSA \
    "curl -fsSL \"$URL.mldsa\" -o \"$DL.mldsa\" || { log 'no ML-DSA signature published'; rm -f \"$DL\" \"$DL.mldsa\"; exit 1; }\n" \
    "[ -s \"$DL.mldsa\" ] || { log 'empty ML-DSA signature'; rm -f \"$DL\" \"$DL.mldsa\"; exit 1; }\n" \
    "\"$BIN/$NAME\" --verify-release \"$DL\" >/dev/null 2>&1 || { log 'ML-DSA signature does not match the release key'; rm -f \"$DL\" \"$DL.mldsa\"; exit 1; }\n" \
    "rm -f \"$DL.mldsa\"\n"

#ifdef __APPLE__
/* Ad-hoc sign the download, or Gatekeeper kills it on first exec. */
#define SKYTALE_UPDATE_CODESIGN \
    "codesign --force --sign - \"$TMP/$NAME\" 2>/dev/null\n"
#else
#define SKYTALE_UPDATE_CODESIGN ""
#endif

/* Unpack only. Nothing runs until the version gate has accepted these bytes. */
#define SKYTALE_UPDATE_UNPACK \
    "rm -rf \"$TMP\" && mkdir -p \"$TMP\"\n" \
    "tar -xzf \"$DL\" -C \"$TMP\" && rm -f \"$DL\"\n" \
    SKYTALE_UPDATE_CODESIGN

/* The version gate runs over the signed tarball's VERSION, since the
 * .version file is unsigned, so an older signed release cannot be replayed.
 * Same rules as release_is_newer. "[.]" splits literally in every awk. */
#define SKYTALE_UPDATE_NEWER_FN \
    "release_newer() {\n" \
    "  awk -v c=\"$1\" -v i=\"$2\" '\n" \
    "    BEGIN {\n" \
    "      ok_c = split(c, a, \"[.]\") >= 3\n" \
    "      ok_i = split(i, b, \"[.]\") >= 3\n" \
    "      for (k = 1; k <= 3; k++) {\n" \
    "        if (a[k] !~ /^[0-9]+/) ok_c = 0\n" \
    "        if (b[k] !~ /^[0-9]+/) ok_i = 0\n" \
    "      }\n" \
    "      if (!ok_c) exit 1\n" \
    "      if (!ok_i) exit 0\n" \
    "      for (k = 1; k <= 3; k++)\n" \
    "        if (a[k] + 0 != b[k] + 0) exit !(a[k] + 0 > b[k] + 0)\n" \
    "      exit 1\n" \
    "    }'\n" \
    "}\n"

#define SKYTALE_UPDATE_VERSION_GATE \
    "NEW_VERSION=$(head -n 1 \"$TMP/VERSION\" 2>/dev/null || true)\n" \
    "OLD_VERSION=$(head -n 1 \"$BIN/VERSION\" 2>/dev/null || true)\n" \
    "release_newer \"$NEW_VERSION\" \"$OLD_VERSION\" || " \
    "{ log \"refusing ${NEW_VERSION:-none}: not newer than installed ${OLD_VERSION:-none}\"; rm -rf \"$TMP\"; exit 1; }\n"

/* Check the new binary starts before $BIN is touched, under a throwaway
 * SKYTALE_HOME so it never reads the user's keys, and with
 * SKYTALE_NO_UPDATE=1 so it starts no updater of its own. */
/* SKYTALE_API_KEY is set empty and the run is --offline: it has no API
 * key and sends no request. */
#define SKYTALE_UPDATE_SMOKE_KEY "SKYTALE_API_KEY= "
#define SKYTALE_UPDATE_SMOKE_ARGS " --offline"

#define SKYTALE_UPDATE_SMOKE \
    "rm -rf \"$SMOKE\" && mkdir -p \"$SMOKE\"\n" \
    SKYTALE_UPDATE_SMOKE_KEY "SKYTALE_NO_UPDATE=1 SKYTALE_HOME=\"$SMOKE\" \"$TMP/$NAME\"" SKYTALE_UPDATE_SMOKE_ARGS " </dev/null 2>&1 | head -5 | grep -q 'MCP server ready' || " \
    "{ log 'the new binary did not start'; rm -rf \"$TMP\" \"$SMOKE\"; exit 1; }\n" \
    "rm -rf \"$SMOKE\"\n"

/* The agent skill is updated with the binary. $BIN/skills is replaced; a
 * host skills directory is refreshed only where it already holds the skill. */
#define SKYTALE_UPDATE_SKILL \
    "if [ -d \"$TMP/skills\" ]; then\n" \
    "  rm -rf \"$BIN/skills\"\n" \
    "  cp -Rp \"$TMP/skills\" \"$BIN/skills\"\n" \
    "  for SKDIR in \"$BIN\"/skills/*/; do\n" \
    "    [ -f \"$SKDIR/SKILL.md\" ] || continue\n" \
    "    SKNAME=${SKDIR%%/}; SKNAME=${SKNAME##*/}\n" \
    "    for SKHOST in \"$HOME/.claude/skills\" \"$HOME/.codex/skills\" \"$HOME/.openclaw/skills\"; do\n" \
    /* The skill's earlier name moves to this one, so only one loads. */ \
    "      [ ! -d \"$SKHOST/skytale-scanner\" ] || { rm -rf \"$SKHOST/$SKNAME\"; mv \"$SKHOST/skytale-scanner\" \"$SKHOST/$SKNAME\"; }\n" \
    "      [ -f \"$SKHOST/$SKNAME/SKILL.md\" ] || continue\n" \
    "      cp -p \"$SKDIR/SKILL.md\" \"$SKHOST/$SKNAME/SKILL.md\"\n" \
    "    done\n" \
    "  done\n" \
    "fi\n"

/* Installs only lib/ (first, to match the binary), the binary, the skill
 * and VERSION. The shipped sources you audited are never replaced. The
 * binary is swapped by an atomic rename; VERSION lands last, so an
 * interrupted update is retried in full. */
#define SKYTALE_UPDATE_INSTALL \
    "if [ -e \"$TMP/lib\" ]; then\n" \
    "  rm -rf \"$BIN/lib\"\n" \
    "  cp -Rp \"$TMP/lib\" \"$BIN/lib\"\n" \
    "fi\n" \
    "cp -p \"$BIN/$NAME\" \"$BIN/$NAME.prev\" 2>/dev/null; true\n" \
    "NEW=\"$BIN/.$NAME.new.$$\"\n" \
    "cp \"$TMP/$NAME\" \"$NEW\"\n" \
    "chmod 755 \"$NEW\"\n" \
    "mv -f \"$NEW\" \"$BIN/$NAME\"\n" \
    SKYTALE_UPDATE_SKILL \
    "mv \"$TMP/VERSION\" \"$BIN/VERSION\" 2>/dev/null; true\n" \
    "rm -rf \"$TMP\"\n"

/* The buffer a caller renders into: the script, the inlined RSA key and the
 * room a render that no longer fits would need (it returns -1 instead). */
#define SKYTALE_UPDATE_SCRIPT_CAP 12288

typedef struct {
    const char *product;     /* client_product_name: the binary and the tarball stem */
    const char *data_dir;    /* holds update.sh, the download, update.log */
    const char *bin_dir;     /* the install being replaced */
    const char *url_base;    /* release channel root, or a file:// directory */
    const char *platform;    /* <os>-<arch>: the tail of the tarball name */
    const char *pubkey_pem;  /* the compiled-in release key, release_pubkey.h */
} UpdateScriptSpec;

/* Returns the byte count, or -1 if the spec is refused (update_spec_policy.h)
 * or the script did not fit. */
static inline int update_script_render(char *out, size_t out_sz,
                                       const UpdateScriptSpec *spec) {
    if (!update_product_allowed(spec->product) ||
        !update_dir_allowed(spec->data_dir) ||
        !update_dir_allowed(spec->bin_dir))
        return -1;
    /* Every attempt logs its outcome to update.log. */
    int n = snprintf(out, out_sz,
        "#!/bin/sh\n"
        "set -e\n"
        "DL='%s/update.tar.gz'\n"
        "TMP='%s/update_tmp'\n"
        "SMOKE='%s/update_smoke_home'\n"
        "NAME='%s'\n"
        "BIN='%s'\n"
        "URL='%s/%s-%s.tar.gz'\n"
        "LOG='%s/update.log'\n"
        "log() { echo \"$(date -u +%%Y-%%m-%%dT%%H:%%M:%%SZ) $*\" >> \"$LOG\"; }\n"
        "trap 'rc=$?; [ $rc -eq 0 ] || log \"failed rc=$rc\"' EXIT\n"
        SKYTALE_UPDATE_NEWER_FN
        "log \"start $URL\"\n"
        SKYTALE_UPDATE_FETCH
        SKYTALE_UPDATE_VERIFY
        SKYTALE_UPDATE_VERIFY_MLDSA
        SKYTALE_UPDATE_UNPACK
        SKYTALE_UPDATE_VERSION_GATE
        SKYTALE_UPDATE_SMOKE
        SKYTALE_UPDATE_INSTALL
        "log \"installed $(cat \"$BIN/VERSION\" 2>/dev/null || echo unknown)\"\n"
        "rm -f '%s/update.sh'\n",
        spec->data_dir, spec->data_dir, spec->data_dir, spec->product, spec->bin_dir,
        spec->url_base, spec->product, spec->platform, spec->data_dir, spec->pubkey_pem,
        spec->data_dir);
    if ((size_t)n >= out_sz) return -1;   /* a negative n wraps above out_sz */
    return n;
}

/* The release channel and verifying key are compiled in; only paths vary. */
static inline int update_script_render_release(char *out, size_t out_sz,
                                               const char *product,
                                               const char *data_dir,
                                               const char *bin_dir,
                                               const char *platform) {
    const UpdateScriptSpec spec = {
        .product = product,
        .data_dir = data_dir,
        .bin_dir = bin_dir,
        .url_base = SKYTALE_RELEASE_URL_BASE,
        .platform = platform,
        .pubkey_pem = SKYTALE_RELEASE_PUBKEY_PEM,
    };
    return update_script_render(out, out_sz, &spec);
}

#endif /* SKYTALE_UPDATE_SCRIPT_H */
