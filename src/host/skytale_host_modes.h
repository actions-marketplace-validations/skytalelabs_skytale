/* The command-line modes of the Skytale host that are not the MCP loop.
 * Each returns the process exit status. */
#ifndef SKYTALE_HOST_MODES_H
#define SKYTALE_HOST_MODES_H

#include "skytale_cli.h"
#include "skytale_host.h"

/* A command-line audit's exit status. A job gates on 1, so a run that never
 * completed (server error, spent allowance, --offline) returns 2. */
typedef enum {
    SKYTALE_EXIT_OK = 0,          /* the audit ran and found nothing */
    SKYTALE_EXIT_FINDINGS = 1,    /* the audit ran and a pin is affected */
    SKYTALE_EXIT_INCOMPLETE = 2,  /* the audit could not be completed */
} SkytaleExitCode;

/* `--setup`: this host's and user's fingerprint, one hex line on stdout. */
int skytale_run_setup(const char *user);

/* `--repair`: drop every re-fetchable cache file in the data dir. */
int skytale_run_repair(const char *data_dir);

/* `--refresh-keys`: a clean keypair, uploaded. */
int skytale_run_refresh_keys(SkytaleHost *h);

/* `--compat`: the client/server verdict against /snapshot. 0 only when compatible. */
int skytale_run_compat(SkytaleHost *h);

/* `--verify`: forced key upload plus one verification search. */
int skytale_run_verify(SkytaleHost *h);

/* `--check-search N`: N probe searches asked of the planner; prints its report and returns its status. */
int skytale_run_check_search(SkytaleHost *h, int rounds);

/* `--dependencies`, `--code` or `--diff`: the host reads every named file (the
 * planner can open none) and sends them as the MCP tool's arguments. The report
 * goes to stdout; returns an SkytaleExitCode. */
int skytale_run_audit(SkytaleHost *h, const SkytaleCli *cli);

/* The allowance note since the last call into h->usage_note and h->usage_refused,
 * then cleared so the next call's note is its own. */
void skytale_host_usage_note(SkytaleHost *h);

/* `--known-answers`: fixed pins with published advisories, audited the normal way.
 * 0 when every answer matched, 1 when any did not, 2 when the check could not run. */
int skytale_run_known_answers(SkytaleHost *h);

#endif /* SKYTALE_HOST_MODES_H */
