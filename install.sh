#!/usr/bin/env bash
# skytale installer.
# Usage: bash install.sh                  (or curl -sL https://skytalelabs.com/install.sh | bash)
#        bash install.sh --key API_KEY    (install with a key you already have)
#
# Downloads a single static binary (no Python, no pip, no venv) and
# configures the MCP hosts on this machine (Claude Code, plus Cursor, Codex CLI
# and Claude Desktop when detected) to use it as an MCP server.
#
# Installs to ~/.skytale/ (override the location with SKYTALE_HOME=/custom/dir):
#   bin/skytale     (MCP server binary)
#   data/             (runtime state, created on first use)
#
# Two orthogonal knobs:
#   SKYTALE_HOME  WHERE to install (the binary reads it at runtime too, so a
#                 client in a custom dir coexists with ~/.skytale). Not special.
#   --cli-only    WHETHER to wire any MCP host. Default wires them; --cli-only
#                 installs just the CLI and leaves every host config untouched
#                 (for CI, scripts, or anyone who drives skytale directly).

set -euo pipefail

PRODUCT=skytale
USAGE_HINT='Search with: %s search requirements.txt'
FIRST_USE=search

# Location override; nothing special about a custom dir. Resolved to an
# absolute path because MCP hosts launch the server themselves: Cursor does
# not expand `~` in `command`, and no host resolves a relative path against
# the cwd the installer happened to run in.
SKYTALE_HOME="${SKYTALE_HOME:-$HOME/.skytale}"
case "$SKYTALE_HOME" in
    \~) SKYTALE_HOME="$HOME" ;;
    \~/*) SKYTALE_HOME="$HOME/${SKYTALE_HOME#\~/}" ;;
    /*) ;;
    *) SKYTALE_HOME="$PWD/$SKYTALE_HOME" ;;
esac
# A `~` that arrives quoted (from an env file, or an MCP host's JSON env
# block) is never expanded by the shell, so the case above maps a bare one to
# $HOME. Installing into the home directory itself is never what was meant,
# and uninstall.sh would then `rm -rf` all of it.
case "$SKYTALE_HOME" in
    "$HOME"|"$HOME"/|/)
        echo "Error: SKYTALE_HOME must name a dedicated directory, not $SKYTALE_HOME" >&2
        exit 1
        ;;
esac
SKYTALE_CONFIG="$SKYTALE_HOME/config"
SKYTALE_BIN="$SKYTALE_HOME/bin/$PRODUCT"
SERVER_URL="${SKYTALE_SERVER_URL:-https://api.skytalelabs.com}"
BASE_URL="${SKYTALE_DOWNLOAD_URL:-https://skytalelabs.com/releases}"
IS_TTY=0; [ -t 1 ] && IS_TTY=1

# --- Output ---
# The one palette and the one left margin. Both are empty off a terminal, so a
# piped install emits plain text at column 0 with no escape codes.
GUTTER="" R="" C_CYAN="" C_DIM=""
if [ "$IS_TTY" -eq 1 ]; then
    GUTTER="     " R=$'\033[0m' C_CYAN=$'\033[1;36m' C_DIM=$'\033[0;36m'
fi
GRADIENT=($'\033[38;5;51m' $'\033[38;5;45m' $'\033[38;5;39m' $'\033[38;5;75m' $'\033[38;5;111m' $'\033[38;5;105m' $'\033[38;5;141m' $'\033[38;5;117m')
SCRAMBLE="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

say() { printf '%s%s%s%s\n' "$GUTTER" "$C_DIM" "$1" "$R"; }

# A path under $HOME shown as ~/..., so a long config path fits one row.
HOME_MARK='~'
tilde() {
    case "$1" in
        "$HOME"/*) printf '%s/%s' "$HOME_MARK" "${1#"$HOME"/}" ;;
        *) printf '%s' "$1" ;;
    esac
}

# --- Cleanup ---
CLEANUP_FILES=""
AUTH_HEADER_FILE=""
# Cursor/wrap restore is for the animations only -- a piped install must emit
# no escape codes at all.
# The trailing `return 0` is load-bearing: an EXIT trap whose last command
# fails replaces the script's own exit status, so a non-TTY install would exit 1
# on a clean run.
cleanup() {
    [ -n "$CLEANUP_FILES" ] && rm -rf "$CLEANUP_FILES"
    [ -n "$AUTH_HEADER_FILE" ] && rm -f "$AUTH_HEADER_FILE"
    [ "$IS_TTY" -eq 1 ] && printf '\033[?25h\033[?7h' 2>/dev/null
    return 0
}
trap cleanup EXIT

# --- Release verification ---

# The public half of the release signing key: the same PEM compiled into
# the binary (release_pubkey.h) and the only key a release is ever
# signed with. It is written out in this
# script's text and never fetched, so a compromise of the release host or
# of the TLS/DNS chain in front of it cannot produce a tarball this
# installer accepts. The private half never leaves the release operator's
# machine. Rotating the key means rotating it here too.
RELEASE_PUBKEY_PEM='-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEApxHARYmQho51Z9gEaqUX
eA+DpNA9n653FE6QT9SznyA2bsI36HZFH/qen2kgPeurbqChL6S1gjuAnyAiUMPi
IwcoPlaKT0KWKLjtNjlW0ZfQaL6DJKGAgnGBpyMVjRGHjWxmNBK1NCwQ9YdZXNIO
PeeRgDmuvTeDd2HhrLB+9bgwZOwGiXtsPgyU+4izIU/v4SQjE+b3trKagWwvtFof
rZjtIoxjJ0Ee2yureJ98Nm8/PRlFe0bqx0SLIBcPpIU2PofcxJhL2vFaSNpvGF5x
PlBhdBC3Hn9GynO2cIMdLkoUJyIUP+DpUixXnDHTq8rmjqUKbOCnez4wUF7yqmdG
H+G46Yb+3WpQKwWOztMZxEyqn3Nw2A2J6UPvXj2kl1HSGif0GhqqUSLME6qBzdGo
s/wfLLvA838Js6KeWnQafdC+A9PNfMuOsifCD/UziTeK6cmyRvJTjvDaBDgg/oDX
mgjEkdeivzHlOnDsHqyOCS/qFITkMnsCM248ldL9pl19/g0u6XL05cuPr8u4i/xV
HuyeBZaQvDMSHY0AUwI14itM5go67ymtVuXauChTuk82Nteq6sha3ntcd/Nnkm9h
gbuAxJwL8MmdY+B8LTpuUuJe4Q/umOr5FWcjF7mWK+yN5TeLPmQCnXcnjiKdO3G3
/jYwFVV09MVXeNgQXXATr3cCAwEAAQ==
-----END PUBLIC KEY-----'

# Fetch a small proof file (.sha384, .sig384) with whatever downloader
# this machine has, to a FILE so the downloader's exit status is the
# verdict. Non-zero for a 404, a dropped connection or an empty body.
fetch_sidecar() {
    local url="$1" dest="$2"
    if command -v curl &>/dev/null; then
        curl -fsSL "$url" -o "$dest" || return 1
    elif command -v wget &>/dev/null; then
        wget -q "$url" -O "$dest" || return 1
    else
        echo "Error: curl or wget required" >&2
        return 1
    fi
    [ -s "$dest" ] || return 1
}

# Prove the tarball was signed by the release key -- the same check the
# self-updater runs before it replaces the binary
# (update_script.h).
#
# The .sha384 is fetched from the same host as the tarball, so the two
# share one point of trust: whoever can publish a trojaned tarball can
# publish a digest that matches it. The signature is the out-of-band
# half. Fail closed on a machine with no openssl(1): an unverifiable
# release is not an installable one, and the alternative is a one-command
# downgrade (strip openssl from PATH, install anything).
#
# $3 is the key to verify against, for the --verify-release seam only;
# the install path leaves it empty and gets the embedded key.
verify_release_signature() {
    local tarball="$1" sig="$2" keyfile="${3:-}" status=0
    if ! command -v openssl &>/dev/null; then
        echo "Error: openssl is required to verify the release signature" >&2
        echo "  Install openssl and re-run -- an unverified release is not installed." >&2
        return 1
    fi
    if [ ! -s "$sig" ]; then
        echo "Error: release signature missing or empty: $sig" >&2
        return 1
    fi
    if [ -z "$keyfile" ]; then
        keyfile="$tarball.pub"
        printf '%s\n' "$RELEASE_PUBKEY_PEM" > "$keyfile"
    fi
    openssl dgst -sha384 -verify "$keyfile" -signature "$sig" "$tarball" >/dev/null 2>&1 || status=1
    rm -f "$tarball.pub"
    if [ "$status" -ne 0 ]; then
        echo "Error: release signature does not match the Skytale release key" >&2
        echo "  The download was tampered with or mis-signed -- nothing was installed." >&2
        return 1
    fi
}

# --- MCP host config ---

# Whatever JSON parser this machine has. Resolved once so "no interpreter"
# stays distinguishable from "the interpreter ran and failed", which under
# set -e aborts the install instead of printing a misleading warning.
MCP_JSON_RUNTIME=""
if command -v python3 &>/dev/null; then
    MCP_JSON_RUNTIME=python3
elif command -v node &>/dev/null; then
    MCP_JSON_RUNTIME=node
fi

# Merge our stdio server entry into one MCP host's JSON config, leaving every
# other server the user has configured there intact. $3 picks the entry shape:
# "stdio" for Claude Code's ~/.claude.json, "args" for Claude Desktop and
# Cursor. Requires MCP_JSON_RUNTIME; callers check that first.
write_mcp_entry() {
    local config_path="$1" binary_path="$2" shape="$3"
    mkdir -p "$(dirname "$config_path")"
    if [ "$MCP_JSON_RUNTIME" = python3 ]; then
        python3 - "$config_path" "$binary_path" "$shape" "$PRODUCT" <<'PYEOF'
import json, sys
config_path, binary_path, shape, name = sys.argv[1:5]
try:
    with open(config_path) as f:
        config = json.load(f)
except (FileNotFoundError, json.JSONDecodeError):
    config = {}
if not isinstance(config, dict):
    config = {}
if not isinstance(config.get("mcpServers"), dict):
    config["mcpServers"] = {}
if shape == "stdio":
    config["mcpServers"][name] = {"type": "stdio", "command": binary_path}
else:
    config["mcpServers"][name] = {"command": binary_path, "args": []}
with open(config_path, "w") as f:
    json.dump(config, f, indent=2)
    f.write("\n")
PYEOF
    else
        node -e "
const fs = require('fs');
const [configPath, binaryPath, shape, name] = process.argv.slice(1);
let config = {};
try { config = JSON.parse(fs.readFileSync(configPath, 'utf8')); } catch {}
if (config === null || typeof config !== 'object' || Array.isArray(config)) config = {};
if (config.mcpServers === null || typeof config.mcpServers !== 'object') config.mcpServers = {};
config.mcpServers[name] = shape === 'stdio'
    ? { type: 'stdio', command: binaryPath }
    : { command: binaryPath, args: [] };
fs.writeFileSync(configPath, JSON.stringify(config, null, 2) + '\n');
" "$config_path" "$binary_path" "$shape" "$PRODUCT"
    fi
}

# Test seam: confines all four host probes to $HOME, so a fixture tree
# decides alone, whatever this machine has installed.
home_only_probes() {
    [ "${SKYTALE_PROBE_HOME_ONLY:-0}" = 1 ]
}

# Cursor ships the same stdio MCP protocol, so it needs only a JSON entry
# pointing at the same binary. Wire it when the machine actually has Cursor:
# the config dir (created on first launch) or the app itself.
cursor_present() {
    [ -d "$HOME/.cursor" ] && return 0
    [ -d "$HOME/Library/Application Support/Cursor" ] && return 0
    [ -d "$HOME/.config/Cursor" ] && return 0
    home_only_probes && return 1
    [ -d "/Applications/Cursor.app" ] && return 0
    command -v cursor &>/dev/null && return 0
    return 1
}

# Claude Desktop takes the same JSON entry shape as Cursor. Wire it when the
# machine actually has it: the config dir (created on first launch) or the app.
# That covers the per-user app bundle, the Linux package layouts, and an
# XDG_CONFIG_HOME that is not ~/.config (Electron honours it).
claude_desktop_present() {
    [ -d "$HOME/Library/Application Support/Claude" ] && return 0
    [ -d "$HOME/Applications/Claude.app" ] && return 0
    [ -d "${XDG_CONFIG_HOME:-$HOME/.config}/Claude" ] && return 0
    [ -d "$HOME/.config/Claude" ] && return 0
    [ -f "$HOME/.local/share/applications/claude-desktop.desktop" ] && return 0
    home_only_probes && return 1
    [ -d "/Applications/Claude.app" ] && return 0
    [ -d "/opt/Claude" ] && return 0
    [ -d "/opt/claude-desktop" ] && return 0
    [ -d "/usr/lib/claude-desktop" ] && return 0
    [ -f "/usr/share/applications/claude-desktop.desktop" ] && return 0
    command -v claude-desktop &>/dev/null && return 0
    return 1
}

# Skytale ships an agent skill (skills/skytale/SKILL.md in the
# release) that teaches a coding agent the tools and the jobs built on them.
# A host that reads skills gets a copy in its skills directory; the MCP
# entry alone leaves the agent to work the tool out from its descriptions.
SKILL_NAME=skytale
# The folder ClawHub installs the same skill into, pinned to a release and
# recorded in its lockfile: leave that copy alone as the one skill.
CLAWHUB_SKILL_NAME=skytale-labs
install_skill() {
    local from_dir="$1" skills_dir="$2"
    [ -f "$from_dir/SKILL.md" ] || return 0
    if [ -f "$skills_dir/$CLAWHUB_SKILL_NAME/SKILL.md" ]; then
        return 0
    fi
    # The skill's earlier name: left in place it would load beside this one.
    rm -rf "$skills_dir/skytale-scanner"
    mkdir -p "$skills_dir/$SKILL_NAME"
    cp "$from_dir/SKILL.md" "$skills_dir/$SKILL_NAME/SKILL.md"
}

# Claude Code is wired by default, detected or not -- its config file appears
# on first run, so "no ~/.claude.json yet" is not "no Claude Code". The probe
# exists to report an honest verdict in the host table.
claude_code_present() {
    [ -f "$HOME/.claude.json" ] && return 0
    [ -d "$HOME/.claude" ] && return 0
    home_only_probes && return 1
    command -v claude &>/dev/null && return 0
    return 1
}

# Codex speaks the same stdio MCP protocol, but keeps its servers in TOML.
# Merge by text, not by re-serialising the file: the machine may have no TOML
# writer (tomllib reads only), and a rewrite would drop the user's comments and
# formatting. Drop any previous [mcp_servers.<product>] table, then append ours --
# so a re-run is idempotent and unrelated tables survive untouched.
write_codex_entry() {
    local config_path="$1" binary_path="$2"
    mkdir -p "$(dirname "$config_path")"
    python3 - "$config_path" "$binary_path" "$PRODUCT" <<'PYEOF'
import re, sys
config_path, binary_path, name = sys.argv[1:4]
table = "[mcp_servers.%s]" % name
# A table header owns its own line; an array value's continuation lines do not
# match, so a multi-line `args = [...]` inside another table is not mistaken
# for one.
HEADER = re.compile(r"^\s*\[\[?[^\[\]]+\]\]?\s*(#.*)?$")
try:
    with open(config_path) as f:
        lines = f.read().splitlines()
except FileNotFoundError:
    lines = []
kept, dropping = [], False
for line in lines:
    if HEADER.match(line):
        dropping = line.split("#")[0].strip() == table
    if not dropping:
        kept.append(line)
while kept and not kept[-1].strip():
    kept.pop()
escaped = binary_path.replace("\\", "\\\\").replace('"', '\\"')
entry = '%s\ncommand = "%s"\n' % (table, escaped)
with open(config_path, "w") as f:
    f.write("\n".join(kept) + "\n\n" if kept else "")
    f.write(entry)
PYEOF
}

# Wire Codex when the machine actually has it: the config dir (created on first
# run) or the CLI itself.
codex_present() {
    [ -d "$HOME/.codex" ] && return 0
    home_only_probes && return 1
    command -v codex &>/dev/null && return 0
    return 1
}

# OpenClaw's config is JSON5 that its own running service rewrites, so the
# entry goes through its CLI rather than a merge of the file.
write_openclaw_entry() {
    local escaped="${1//\\/\\\\}"
    escaped="${escaped//\"/\\\"}"
    openclaw mcp set "$PRODUCT" "{\"command\":\"$escaped\",\"args\":[]}" >/dev/null
}

openclaw_present() {
    [ -d "$HOME/.openclaw" ] && return 0
    home_only_probes && return 1
    command -v openclaw &>/dev/null && return 0
    return 1
}

# --- Host selection ---

# Where each host keeps its server list. Resolved before the probes so the
# detection table can name the exact file each host would get.
CLAUDE_CONFIG="$HOME/.claude.json"
CURSOR_CONFIG="$HOME/.cursor/mcp.json"
CODEX_CONFIG="$HOME/.codex/config.toml"
OPENCLAW_CONFIG="$HOME/.openclaw/openclaw.json"
case "$(uname -s)" in
    Darwin) DESKTOP_CONFIG="$HOME/Library/Application Support/Claude/claude_desktop_config.json" ;;
    *)      DESKTOP_CONFIG="${XDG_CONFIG_HOME:-$HOME/.config}/Claude/claude_desktop_config.json" ;;
esac

DETECTED_CLAUDE_CODE=0
DETECTED_CURSOR=0
DETECTED_CODEX=0
DETECTED_DESKTOP=0
DETECTED_OPENCLAW=0

# Turn the flags and the probes into one selection, so every host is decided in
# one place. What the probes saw is kept separately from what will be wired:
# the table shows both, which is how a probe miss becomes visible instead of a
# silent skip.
resolve_host_selection() {
    if claude_code_present; then DETECTED_CLAUDE_CODE=1; fi
    if cursor_present; then DETECTED_CURSOR=1; fi
    if codex_present; then DETECTED_CODEX=1; fi
    if claude_desktop_present; then DETECTED_DESKTOP=1; fi
    if openclaw_present; then DETECTED_OPENCLAW=1; fi
    if [ "$CONFIGURE_CURSOR" = auto ]; then CONFIGURE_CURSOR="$DETECTED_CURSOR"; fi
    if [ "$CONFIGURE_CODEX" = auto ]; then CONFIGURE_CODEX="$DETECTED_CODEX"; fi
    if [ "$CONFIGURE_DESKTOP" = auto ]; then CONFIGURE_DESKTOP="$DETECTED_DESKTOP"; fi
    if [ "$CONFIGURE_OPENCLAW" = auto ]; then CONFIGURE_OPENCLAW="$DETECTED_OPENCLAW"; fi
}

# One table row: choice number, whether it will be wired, the probe verdict,
# and the config file it would be written to.
host_row() {
    local number="$1" selected="$2" detected="$3" label="$4" config_path="$5"
    local mark="[ ]" verdict="not detected" name_colour="$C_DIM"
    if [ "$selected" = 1 ]; then mark="[x]" name_colour="$C_CYAN"; fi
    [ "$detected" = 1 ] && verdict="detected"
    printf '%s  %s%s %s %-15s%s%s %-13s %s%s\n' "$GUTTER" "$name_colour" "$number" "$mark" "$label" \
        "$R" "$C_DIM" "$verdict" "$(tilde "$config_path")" "$R"
}

print_host_table() {
    echo ""
    say "MCP hosts ([x] = will be wired):"
    host_row 1 "$CONFIGURE_CLAUDE_CODE" "$DETECTED_CLAUDE_CODE" "Claude Code" "$CLAUDE_CONFIG"
    host_row 2 "$CONFIGURE_CURSOR" "$DETECTED_CURSOR" "Cursor" "$CURSOR_CONFIG"
    host_row 3 "$CONFIGURE_CODEX" "$DETECTED_CODEX" "Codex CLI" "$CODEX_CONFIG"
    host_row 4 "$CONFIGURE_DESKTOP" "$DETECTED_DESKTOP" "Claude Desktop" "$DESKTOP_CONFIG"
    host_row 5 "$CONFIGURE_OPENCLAW" "$DETECTED_OPENCLAW" "OpenClaw" "$OPENCLAW_CONFIG"
}

# A --cursor/--no-cursor/--desktop/--no-desktop flag is an explicit
# instruction; the prompt must not undo it.
select_host() {
    case "$1" in
        1) CONFIGURE_CLAUDE_CODE=1 ;;
        2) if [ -n "$CURSOR_PINNED" ]; then
               say "  Cursor is pinned by $CURSOR_PINNED -- leaving it as is."
           else CONFIGURE_CURSOR=1; fi ;;
        3) CONFIGURE_CODEX=1 ;;
        4) if [ -n "$DESKTOP_PINNED" ]; then
               say "  Claude Desktop is pinned by $DESKTOP_PINNED -- leaving it as is."
           else CONFIGURE_DESKTOP=1; fi ;;
        5) CONFIGURE_OPENCLAW=1 ;;
        *) say "  Ignoring \"$1\" (expected 1-5)." ;;
    esac
}

deselect_unpinned_hosts() {
    CONFIGURE_CLAUDE_CODE=0
    CONFIGURE_CODEX=0
    CONFIGURE_OPENCLAW=0
    if [ -z "$CURSOR_PINNED" ]; then CONFIGURE_CURSOR=0; fi
    if [ -z "$DESKTOP_PINNED" ]; then CONFIGURE_DESKTOP=0; fi
}

# Let the user correct the autodetected list before anything is written. Under
# `curl ... | bash` stdin is the script itself, so the answer has to come from
# the terminal directly; with no terminal (CI, piped non-interactive) there is
# no prompt and pure autodetection stands.
select_hosts_interactively() {
    [ "$IS_TTY" -eq 1 ] || return 0
    [ -r /dev/tty ] || return 0
    local answer="" choice before
    before="$CONFIGURE_CLAUDE_CODE$CONFIGURE_CURSOR$CONFIGURE_CODEX$CONFIGURE_DESKTOP$CONFIGURE_OPENCLAW"
    printf '%s%sEnter to accept, numbers to choose (e.g. "1 4"), "n" for none:%s ' "$GUTTER" "$C_DIM" "$R"
    read -r answer </dev/tty || return 0
    case "$answer" in
        "") return 0 ;;
        n|N|none|NONE) deselect_unpinned_hosts ;;
        # The numbers ARE the selection, not edits to it.
        *) deselect_unpinned_hosts
           for choice in $answer; do select_host "$choice"; done ;;
    esac
    # Shown again only when the answer changed it: the same table twice reads as a stutter.
    if [ "$before" != "$CONFIGURE_CLAUDE_CODE$CONFIGURE_CURSOR$CONFIGURE_CODEX$CONFIGURE_DESKTOP$CONFIGURE_OPENCLAW" ]; then
        print_host_table
    fi
}

# Starring is the user's own choice: asked on a terminal only, default no, and
# done through their existing gh login. Anyone else just gets the link.
offer_star() {
    local answer=""
    if [ "$IS_TTY" -eq 1 ] && [ -r /dev/tty ] && command -v gh >/dev/null 2>&1 \
            && gh auth status >/dev/null 2>&1; then
        printf '%s%sStar skytalelabs/skytale on GitHub? [y/N]%s ' "$GUTTER" "$C_DIM" "$R"
        read -r answer </dev/tty || return 0
        case "$answer" in
            y|Y|yes|YES) gh api -X PUT /user/starred/skytalelabs/skytale --silent && say "Starred. Thank you." ;;
        esac
        return 0
    fi
    say "Find it useful? Star it: https://github.com/skytalelabs/skytale"
}

# Mails a sign-up link to --email; opening it puts this install's key on the
# account, so the key searches with no copy and paste.
request_sign_up() {
    case "$SKYTALE_EMAIL" in
        *[\"\\[:space:]]*|*@*@*|@*) say "Not an email address: $SKYTALE_EMAIL"; return 0 ;;
        ?*@?*.?*) ;;
        *) say "Not an email address: $SKYTALE_EMAIL"; return 0 ;;
    esac
    local body out code resp
    body="{\"email\":\"$SKYTALE_EMAIL\",\"purpose\":\"signup\",\"api_key\":\"$SKYTALE_API_KEY\"}"
    out="$(curl -s --connect-timeout 5 --max-time 15 -w '\n%{http_code}' \
        -X POST -H 'Content-Type: application/json' -d "$body" "$SERVER_URL/request-link" 2>/dev/null || true)"
    code="${out##*$'\n'}"
    resp="${out%$'\n'*}"
    case "$code:$resp" in
        200:*waitlisted*) say "You are on the waitlist. We will email $SKYTALE_EMAIL as soon as a place opens." ;;
        200:*) say "Check $SKYTALE_EMAIL and open the link we sent to start searching."
               say "Link expired or never arrived? Run this command again."
               say "Signing up accepts https://skytalelabs.com/terms.html and https://skytalelabs.com/privacy.html" ;;
        409:*) say "This install is already signed up." ;;
        *) say "Sign-up failed (HTTP ${code:-none}): $(printf '%s' "$resp" | sed -n 's/.*"error"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')" ;;
    esac
}

# A key registered here has no account, and searching needs one. A fresh key
# asks for the address on a terminal (Enter skips); --email skips the question.
sign_up_step() {
    if [ -z "$SKYTALE_EMAIL" ] && [ "$NEEDS_REGISTER" -eq 1 ] && [ "$IS_TTY" -eq 1 ] && [ -r /dev/tty ]; then
        printf '%s%sEmail to start searching (Enter to skip):%s ' "$GUTTER" "$C_DIM" "$R"
        read -r SKYTALE_EMAIL </dev/tty || SKYTALE_EMAIL=""
    fi
    if [ -n "$SKYTALE_EMAIL" ]; then
        request_sign_up
    elif [ "$NEEDS_REGISTER" -eq 1 ]; then
        say "Sign up to start searching: re-run with --email you@company.com"
    fi
}

# --- Flags ---
CONFIGURE_MCP=1         # wire Claude Code + Cursor + Codex + Desktop MCP by default; --cli-only turns it off
CONFIGURE_CLAUDE_CODE=1 # default-on: the one host we wire without requiring a probe hit
CONFIGURE_CURSOR=auto   # detection is the fallback; --cursor/--no-cursor decide outright
CONFIGURE_CODEX=auto    # detection only; no flag pins it
CONFIGURE_OPENCLAW=auto # detection only, like Codex
CONFIGURE_DESKTOP=auto  # same contract as CONFIGURE_CURSOR: --desktop/--no-desktop override detection
CURSOR_PINNED=""        # which flag decided the host, if any -- the interactive
DESKTOP_PINNED=""       # prompt refuses to change a flag-pinned host
SELECT_HOSTS_ONLY=0     # internal seam, handled after the whole flag list is parsed
SKYTALE_EMAIL=""        # --email: sign up with this address (request_sign_up)

while [ $# -gt 0 ]; do
    case "$1" in
        --help|-h)
            cat <<'USAGE'
Skytale installer - encrypted dependency search.

Usage:
  bash install.sh                  # install; searching then needs the email sign-up
  bash install.sh --key API_KEY    # install with a key you already have
  bash install.sh --email ADDRESS  # install and sign up; open the emailed link to start searching
  bash install.sh --cursor         # also configure Cursor
  bash install.sh --no-desktop     # skip Claude Desktop
  bash install.sh --cli-only       # install the CLI only, no MCP config
  curl -sL https://skytalelabs.com/install.sh | bash -s -- <options>   # the same, from the site

Claude Code is configured by default, and Cursor, Codex CLI, Claude Desktop and
OpenClaw when detected. The detected hosts are listed before anything is written, and on
a terminal you can replace that list by typing the numbers you want; a piped,
non-interactive install takes the detected list as is.
  --cursor      configure Cursor whether or not it is detected
  --no-cursor   leave Cursor's config alone
  --desktop     configure Claude Desktop whether or not it is detected
  --no-desktop  leave Claude Desktop's config alone

Env:
  SKYTALE_HOME=/custom/dir   install location (default ~/.skytale)
USAGE
            exit 0
            ;;
        --detect-desktop)
            # Internal seam: report the Claude Desktop probe's verdict as an
            # exit status and stop, so detection is testable without a download.
            claude_desktop_present && exit 0
            exit 1
            ;;
        --select-hosts)
            # Internal seam: run the detection table and the selection prompt
            # alone, then report the verdict. Deferred until the whole flag
            # list is parsed so --no-desktop --select-hosts works either way.
            SELECT_HOSTS_ONLY=1
            shift
            ;;
        --write-codex-config)
            # Internal seam: merge the Codex entry and exit, so the TOML merge
            # is testable without a download. Arg: <config-path>.
            shift
            write_codex_entry "${1:?--write-codex-config needs a config path}" "$SKYTALE_BIN"
            exit 0
            ;;
        --write-openclaw-config)
            # Internal seam: save the OpenClaw entry through its CLI and exit.
            write_openclaw_entry "$SKYTALE_BIN"
            exit $?
            ;;
        --verify-release)
            # Internal seam: run the signature gate on one file and report
            # its verdict as an exit status, so the gate is testable without
            # a download. Args: <tarball> <signature> [public-key-file]; the
            # key argument exists for the test's throwaway pair.
            shift
            verify_release_signature "${1:?--verify-release needs a tarball}" \
                "${2:?--verify-release needs a signature file}" "${3:-}" || exit 1
            exit 0
            ;;
        --install-skill)
            # Internal seam: copy the skill from one directory into a skills
            # directory and exit. Args: <release-skill-dir> <skills-dir>.
            shift
            install_skill "${1:?--install-skill needs the release skill dir}" \
                "${2:?--install-skill needs a skills dir}"
            exit 0
            ;;
        --write-mcp-config)
            # Internal seam: merge one host entry and exit, so the merge is
            # testable without a download. Args: <config-path> <stdio|args>.
            shift
            write_mcp_entry "${1:?--write-mcp-config needs a config path}" \
                "$SKYTALE_BIN" "${2:?--write-mcp-config needs an entry shape}"
            exit 0
            ;;
        --offer-star)
            # Internal seam: run the star prompt alone and exit.
            offer_star
            exit 0
            ;;
        --sign-up-step)
            # Internal seam: the end-of-install sign-up for a key just registered, and exit.
            SKYTALE_API_KEY="${2:?--sign-up-step needs a key}"
            NEEDS_REGISTER=1
            sign_up_step
            exit 0
            ;;
        --request-sign-up)
            # Internal seam: mail the sign-up link for an address and key alone, and exit.
            SKYTALE_EMAIL="${2:?--request-sign-up needs an address}"
            SKYTALE_API_KEY="${3:?--request-sign-up needs a key}"
            request_sign_up
            exit 0
            ;;
        --cli-only|--no-mcp)
            CONFIGURE_MCP=0
            shift
            ;;
        --cursor)
            CONFIGURE_CURSOR=1
            CURSOR_PINNED=--cursor
            shift
            ;;
        --no-cursor)
            CONFIGURE_CURSOR=0
            CURSOR_PINNED=--no-cursor
            shift
            ;;
        --desktop)
            CONFIGURE_DESKTOP=1
            DESKTOP_PINNED=--desktop
            shift
            ;;
        --no-desktop)
            CONFIGURE_DESKTOP=0
            DESKTOP_PINNED=--no-desktop
            shift
            ;;
        --email)
            shift
            SKYTALE_EMAIL="${1:-}"
            if [ -z "$SKYTALE_EMAIL" ]; then
                echo "Error: --email needs an address" >&2
                exit 1
            fi
            shift
            ;;
        --key)
            shift
            SKYTALE_API_KEY="${1:-}"
            if [ -z "$SKYTALE_API_KEY" ]; then
                echo "Error: --key needs an API key" >&2
                echo "Usage: bash install.sh --key YOUR_API_KEY" >&2
                exit 1
            fi
            shift
            ;;
        *)
            shift
            ;;
    esac
done

if [ "$SELECT_HOSTS_ONLY" = "1" ]; then
    resolve_host_selection
    print_host_table
    select_hosts_interactively
    printf 'hosts: claude_code=%s cursor=%s codex=%s desktop=%s openclaw=%s\n' \
        "$CONFIGURE_CLAUDE_CODE" "$CONFIGURE_CURSOR" "$CONFIGURE_CODEX" "$CONFIGURE_DESKTOP" "$CONFIGURE_OPENCLAW"
    exit 0
fi

# =====================================================================
# Phase 0: Banner
# =====================================================================
# The animation runs BEFORE any network work, so a slow connection never
# shows a blank terminal.

BANNER='        _          _        _
    ___| | ___   _| |_ __ _| | ___
   / __| |/ / | | | __/ _` | |/ _ \
   \__ \   <| |_| | || (_| | |  __/
   |___/_|\_\\__, |\__\__,_|_|\___|
             |___/

     Skytale
     Encrypted dependency search built on fully homomorphic encryption (FHE).
     Your package names leave as ciphertext the server cannot decrypt.
     FHEasy Mode.'

decrypt_banner() {
    local sw=4
    # Rows past the art and the product name are the description, drawn dim.
    local title_row=7
    # A full animation is one frame per column plus the hold, about six seconds
    # of real sleep with no work in it. The defaults are the shipped timings, so
    # a user's output is unchanged; the overrides let an automated run of this
    # script draw the same frames at a speed nobody has to wait for.
    local frame_s="${SKYTALE_BANNER_FRAME_S:-0.07}" hold_s="${SKYTALE_BANNER_HOLD_S:-0.5}"

    local -a lines=()
    while IFS= read -r l; do lines+=("$l"); done <<< "$BANNER"
    local nlines=${#lines[@]} maxlen=0
    for l in "${lines[@]}"; do [ "${#l}" -gt "$maxlen" ] && maxlen=${#l}; done

    printf '\033[?25l\033[?7l'
    printf '\n'
    local total=$((maxlen + sw + 1))
    for ((f=0; f<total; f++)); do
        [ "$f" -gt 0 ] && printf '\033[%dA' "$nlines"
        for ((row=0; row<nlines; row++)); do
            local line="${lines[$row]}"
            if [ ${#line} -eq 0 ]; then printf '\033[2K\n'; continue; fi
            local lc=$C_CYAN
            [ "$row" -gt "$title_row" ] && lc=$C_DIM
            local out=""
            for ((col=0; col<maxlen; col++)); do
                local c="${line:$col:1}"
                if [ -z "$c" ] || [ "$c" = " " ]; then
                    out+=" "
                elif [ "$col" -lt "$((f - sw))" ]; then
                    out+="${lc}${c}${R}"
                else
                    out+="${GRADIENT[$(( (f + col) % 8 ))]}${SCRAMBLE:$((RANDOM % 62)):1}${R}"
                fi
            done
            printf '\033[2K%s\n' "$out"
        done
        sleep "$frame_s"
    done
    sleep "$hold_s"
    printf '\033[?25h\033[?7h\n'
}

# One dim status line per slow step, TTY only: non-TTY output stays plain text.
step_note() { [ "$IS_TTY" -eq 1 ] && say "$1"; return 0; }

[ "$IS_TTY" -eq 1 ] && decrypt_banner

# =====================================================================
# Phase 1: Resolve API key (fast -- validates server before downloading)
# =====================================================================

# Priority: 1) --key (already set)  2) env var  3) existing config  4) register
if [ -n "${SKYTALE_API_KEY:-}" ]; then
    true
elif [ -f "$SKYTALE_CONFIG" ] && grep -q '^api_key=' "$SKYTALE_CONFIG" 2>/dev/null; then
    SKYTALE_API_KEY="$(grep '^api_key=' "$SKYTALE_CONFIG" | cut -d= -f2-)"
fi
SKYTALE_API_KEY="${SKYTALE_API_KEY:-}"
SKYTALE_API_KEY="${SKYTALE_API_KEY%"${SKYTALE_API_KEY##*[![:space:]]}"}"

mkdir -p "$SKYTALE_HOME"

# Connectivity check -- verify server is reachable before downloading.
# Uses /up, which needs no key.
step_note "Checking $SERVER_URL ..."
if [ -z "$SKYTALE_API_KEY" ]; then
    if ! curl -sf --connect-timeout 5 --max-time 10 "$SERVER_URL/up" >/dev/null 2>&1; then
        echo "Error: cannot reach $SERVER_URL (check your network connection)" >&2
        exit 1
    fi
    NEEDS_REGISTER=1
else
    # Validate the existing key. A 401 never mints a replacement, because a
    # fresh key does not carry the account over: retry, then fail and leave the config.
    # The header goes through a file (mktemp is 0600) rather than the curl
    # command line: anyone on the machine can read /proc/<pid>/cmdline, so an
    # argv header leaks the key to every local user for the request's lifetime.
    AUTH_HEADER_FILE="$(mktemp)"
    printf 'Authorization: Bearer %s\n' "$SKYTALE_API_KEY" > "$AUTH_HEADER_FILE"
    ATTEMPT=0
    while :; do
        ATTEMPT=$((ATTEMPT + 1))
        VALIDATE_TMP="$(mktemp)"
        HTTP_CODE="$(curl -s -w '%{http_code}' -o "$VALIDATE_TMP" --connect-timeout 5 --max-time 10 \
            -H @"$AUTH_HEADER_FILE" "$SERVER_URL/validate-key" 2>/dev/null)" || HTTP_CODE="000"
        if [ "$HTTP_CODE" = "401" ]; then
            rm -f "$VALIDATE_TMP"
            if [ "$ATTEMPT" -lt 3 ]; then
                sleep $((ATTEMPT * 2))
                continue
            fi
            echo "Error: server rejected the existing API key (HTTP 401, 3 attempts)." >&2
            echo "  Keeping $SKYTALE_CONFIG untouched -- not registering a replacement key." >&2
            echo "  If the key really is dead:" >&2
            echo "    - re-run with your known key:  SKYTALE_API_KEY=YOUR_API_KEY bash install.sh" >&2
            echo "    - or remove $SKYTALE_CONFIG and re-run to register a fresh key" >&2
            echo "      (a fresh key has no account until you sign up with your email; a plan does not carry over)." >&2
            exit 1
        elif [ "$HTTP_CODE" = "000" ]; then
            # Server unreachable -- keep existing key and hope for the best.
            NEEDS_REGISTER=0
        else
            NEEDS_REGISTER=0
        fi
        rm -f "$VALIDATE_TMP"
        break
    done
    rm -f "$AUTH_HEADER_FILE"
    AUTH_HEADER_FILE=""
fi

# =====================================================================
# Phase 2: Download binary (skip if already up to date)
# =====================================================================

ARCH="$(uname -m)"
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$ARCH" in
    x86_64)  ARCH="x86_64" ;;
    arm64)   ARCH="arm64" ;;
    aarch64) ARCH="arm64" ;;
    *) echo "Error: unsupported architecture: $ARCH" >&2; exit 1 ;;
esac
PLATFORM="${OS}-${ARCH}"

# Intel Mac (darwin-x86_64) is not yet supported -- no binary exists.
if [ "$PLATFORM" = "darwin-x86_64" ]; then
    echo "" >&2
    echo "Skytale does not support Intel Macs (darwin-x86_64) yet." >&2
    echo "We currently ship: macOS Apple Silicon (arm64) and Linux (x86_64)." >&2
    echo "" >&2
    echo "If you're on an Apple Silicon Mac, try running in a native arm64 terminal." >&2
    echo "Otherwise, please reach out at https://skytalelabs.com" >&2
    echo "" >&2
    exit 1
fi

# Fetch remote version (used for skip-check and CDN cache-busting).
REMOTE_VERSION="$(curl -fsSL "$BASE_URL/$PRODUCT-${PLATFORM}.version" 2>/dev/null)" || REMOTE_VERSION=""
# Reject anything that isn't a plain version string (e.g. HTML served by CDN on 404).
# Version format: hex + digits + date, optional dots/hyphens. Max 64 chars.
if [ -n "$REMOTE_VERSION" ] && ! printf '%s' "$REMOTE_VERSION" | grep -Eq '^[A-Za-z0-9._-]{1,64}$'; then
    REMOTE_VERSION=""
fi

# Version check -- skip download if installed version matches remote.
SKIP_DOWNLOAD=0
if [ -f "$SKYTALE_HOME/bin/VERSION" ]; then
    INSTALLED_VERSION="$(cat "$SKYTALE_HOME/bin/VERSION")"
    if [ -n "$REMOTE_VERSION" ] && [ "$INSTALLED_VERSION" = "$REMOTE_VERSION" ]; then
        SKIP_DOWNLOAD=1
    fi
fi

mkdir -p "$SKYTALE_HOME/bin" "$SKYTALE_HOME/data"

if [ "$SKIP_DOWNLOAD" -eq 0 ]; then
    DLDIR="$(mktemp -d)"
    CLEANUP_FILES="$DLDIR"

    CACHE_BUST=""
    [ -n "$REMOTE_VERSION" ] && CACHE_BUST="?v=$REMOTE_VERSION"
    TARBALL_URL="$BASE_URL/$PRODUCT-${PLATFORM}.tar.gz${CACHE_BUST}"
    SHA384_URL="$BASE_URL/$PRODUCT-${PLATFORM}.tar.gz.sha384${CACHE_BUST}"
    SIG_URL="$BASE_URL/$PRODUCT-${PLATFORM}.tar.gz.sig384${CACHE_BUST}"

    # The tarball is the slowest step, so on a TTY it is fetched with the
    # downloader's own progress bar. Non-TTY installs stay silent.
    DL_BAR_COLUMNS=60
    DL_CURL_FLAGS=(-fsSL)
    DL_WGET_FLAGS=(-q)
    if [ "$IS_TTY" -eq 1 ]; then
        DL_CURL_FLAGS=(-f '-#' -S -L)
        DL_WGET_FLAGS=(-q --show-progress)
    fi

    step_note "Downloading $PRODUCT (${PLATFORM}) ..."
    if command -v curl &>/dev/null; then
        # curl sizes its bar from COLUMNS and draws it at column 0, so it is
        # kept short, tinted, and erased once the transfer is done.
        printf '%s' "$C_DIM"
        if ! COLUMNS="$DL_BAR_COLUMNS" curl "${DL_CURL_FLAGS[@]}" "$TARBALL_URL" -o "$DLDIR/skytale.tar.gz"; then
            printf '%s' "$R"
            echo "Error: download failed from $TARBALL_URL" >&2
            echo "Check your network connection and try again." >&2
            exit 1
        fi
        printf '%s' "$R"
        [ "$IS_TTY" -eq 1 ] && printf '\033[1A\033[2K'
    elif command -v wget &>/dev/null; then
        if ! wget "${DL_WGET_FLAGS[@]}" "$TARBALL_URL" -O "$DLDIR/skytale.tar.gz"; then
            echo "Error: download failed from $TARBALL_URL" >&2
            exit 1
        fi
    else
        echo "Error: curl or wget required" >&2
        exit 1
    fi

    # sha384 verify is MANDATORY: a failed .sha384 fetch is fatal, so the
    # tarball is only extracted with a verified hash.
    if ! fetch_sidecar "$SHA384_URL" "$DLDIR/expected.sha384"; then
        echo "Error: failed to fetch $SHA384_URL (cannot verify download integrity)" >&2
        exit 1
    fi
    EXPECTED="$(awk '{print $1}' "$DLDIR/expected.sha384")"
    if command -v shasum &>/dev/null; then
        ACTUAL="$(shasum -a 384 "$DLDIR/skytale.tar.gz" | awk '{print $1}')"
    elif command -v sha384sum &>/dev/null; then
        ACTUAL="$(sha384sum "$DLDIR/skytale.tar.gz" | awk '{print $1}')"
    else
        echo "Error: neither shasum nor sha384sum available (cannot verify download)" >&2
        exit 1
    fi
    if [ "$ACTUAL" != "$EXPECTED" ]; then
        echo "Error: checksum mismatch (download corrupted or tampered)" >&2
        echo "  expected: $EXPECTED" >&2
        echo "  got:      $ACTUAL" >&2
        exit 1
    fi

    # Signature verify is MANDATORY, and it is the half the sha384 cannot
    # do: the digest comes off the same host as the tarball.
    if ! fetch_sidecar "$SIG_URL" "$DLDIR/skytale.tar.gz.sig"; then
        echo "Error: failed to fetch $SIG_URL (cannot verify the release signature)" >&2
        exit 1
    fi
    verify_release_signature "$DLDIR/skytale.tar.gz" "$DLDIR/skytale.tar.gz.sig" || exit 1

    if ! tar -xzf "$DLDIR/skytale.tar.gz" -C "$SKYTALE_HOME/bin"; then
        echo "Error: failed to extract tarball (file may be corrupted)" >&2
        exit 1
    fi
    chmod +x "$SKYTALE_BIN"

    if [ "$OS" = "darwin" ]; then
        xattr -cr "$SKYTALE_HOME/bin" 2>/dev/null || true
        codesign --force --sign - "$SKYTALE_BIN" 2>/dev/null || true
    fi

    # Smoke test: verify the binary actually runs. Its output is captured
    # whole and matched after: a pipe into `grep -q` can fail under pipefail.
    SMOKE_OUT="$(printf '\n' | "$SKYTALE_BIN" 2>&1 || true)"
    if [[ "$SMOKE_OUT" != *"MCP server ready"* ]]; then
        echo "Error: binary failed to start (wrong platform or missing dependencies?)" >&2
        exit 1
    fi

    rm -rf "$DLDIR"
    CLEANUP_FILES=""
fi

# Register with device identity if no key yet.
if [ "$NEEDS_REGISTER" -eq 1 ]; then
    DEVICE_ID="$("$SKYTALE_BIN" --setup 2>/dev/null)" || DEVICE_ID=""
    REG_BODY="{}"
    if [ -n "$DEVICE_ID" ]; then
        REG_BODY="{\"device_hash\":\"$DEVICE_ID\"}"
    fi
    # The status and the server's own words, so a refusal is quoted to the
    # user: `-s` without `-f` lets an error body survive.
    REG_OUT="$(curl -s --connect-timeout 5 --max-time 10 -w '\n%{http_code}' \
        -X POST -H 'Content-Type: application/json' \
        -d "$REG_BODY" "$SERVER_URL/register" 2>/dev/null || true)"
    REG_CODE="${REG_OUT##*$'\n'}"
    REG_RESP="${REG_OUT%$'\n'*}"
    if [ -n "$REG_RESP" ]; then
        SKYTALE_API_KEY="$(printf '%s' "$REG_RESP" | sed -n 's/.*"api_key"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')"
    fi
    if [ -z "$SKYTALE_API_KEY" ]; then
        if [ -z "$REG_CODE" ] || [ "$REG_CODE" = "000" ]; then
            echo "Error: failed to register API key (no response from $SERVER_URL -- is it reachable?)" >&2
        else
            echo "Error: failed to register API key (HTTP $REG_CODE from $SERVER_URL/register)" >&2
            REG_WHY="$(printf '%s' "$REG_RESP" | sed -n 's/.*"error"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')"
            if [ -n "$REG_WHY" ]; then echo "  server said: $REG_WHY" >&2; fi
        fi
        echo "You can retry or pass a key manually:" >&2
        echo "  curl -sL https://skytalelabs.com/install.sh | bash -s -- --key YOUR_API_KEY" >&2
        exit 1
    fi
fi

# =====================================================================
# Phase 3: Write config and configure the MCP hosts
# =====================================================================

# Merge config -- preserve user-added keys not set by the installer.
NEW_CONFIG="$(mktemp)"
# The client mints its own install id per API key; a uuid= line from an
# older install is dropped.
printf 'api_key=%s\n' "$SKYTALE_API_KEY" > "$NEW_CONFIG"
if [ -f "$SKYTALE_CONFIG" ]; then
    while IFS= read -r line; do
        key="${line%%=*}"
        if [ -n "$key" ] && [ "$key" != uuid ] && ! grep -q "^${key}=" "$NEW_CONFIG" 2>/dev/null; then
            printf '%s\n' "$line" >> "$NEW_CONFIG"
        fi
    done < "$SKYTALE_CONFIG"
fi
mv "$NEW_CONFIG" "$SKYTALE_CONFIG"
chmod 600 "$SKYTALE_CONFIG"

# Migrate: remove old uuid file
rm -f "$SKYTALE_HOME/uuid"

# Clear the cached index; it downloads again on first use.
rm -f "$SKYTALE_HOME/data/page_cache_"*.bin
rm -f "$SKYTALE_HOME/data/warmup"*.bin "$SKYTALE_HOME/data/warmup"*.hash

# Configure the MCP hosts -- just the command path, no secrets.
# --cli-only skips all of them: install the binary, leave every config alone.
# The config paths and the probes live with the other host code above.
CONFIGURED_CLAUDE_CODE=0
CONFIGURED_CURSOR=0
CONFIGURED_CODEX=0
CONFIGURED_DESKTOP=0

if [ "$CONFIGURE_MCP" = "0" ]; then
    echo "CLI-only install at $SKYTALE_HOME -- not touching Claude/Cursor/Codex/Desktop MCP config." >&2
    if [ "$SKYTALE_HOME" != "$HOME/.$PRODUCT" ]; then
        echo "  Run it with: SKYTALE_HOME=$SKYTALE_HOME $SKYTALE_BIN" >&2
    fi
elif [ -z "$MCP_JSON_RUNTIME" ]; then
    echo "Warning: neither python3 nor Node.js found. Please manually add to $CLAUDE_CONFIG" >&2
    echo "  (and to $CURSOR_CONFIG if you use Cursor):" >&2
    cat <<MANUAL
{
  "mcpServers": {
    "$PRODUCT": {
      "type": "stdio",
      "command": "$SKYTALE_BIN"
    }
  }
}
MANUAL
    echo "  (and to $CODEX_CONFIG if you use Codex CLI):" >&2
    cat <<MANUAL
[mcp_servers.$PRODUCT]
command = "$SKYTALE_BIN"
MANUAL
    echo "" >&2
else
    # Decide every host first, show the verdict, and let a terminal user correct
    # it -- all before a single config file is touched.
    resolve_host_selection
    print_host_table
    select_hosts_interactively
    echo ""

    if [ "$CONFIGURE_CLAUDE_CODE" = "1" ]; then
        write_mcp_entry "$CLAUDE_CONFIG" "$SKYTALE_BIN" stdio
        install_skill "$SKYTALE_HOME/bin/skills/$SKILL_NAME" "$HOME/.claude/skills"
        CONFIGURED_CLAUDE_CODE=1
        say "Configured Claude Code"
    fi

    if [ "$CONFIGURE_CURSOR" = "1" ]; then
        write_mcp_entry "$CURSOR_CONFIG" "$SKYTALE_BIN" args
        CONFIGURED_CURSOR=1
        say "Configured Cursor"
    fi

    # Codex CLI: same binary, TOML config. The TOML merge is text-based python3
    # only -- Node.js cannot stand in for it here.
    if [ "$CONFIGURE_CODEX" = "1" ]; then
        if [ "$MCP_JSON_RUNTIME" = python3 ]; then
            write_codex_entry "$CODEX_CONFIG" "$SKYTALE_BIN"
            install_skill "$SKYTALE_HOME/bin/skills/$SKILL_NAME" "$HOME/.codex/skills"
            CONFIGURED_CODEX=1
            say "Configured Codex CLI"
        else
            echo "Warning: python3 not found. Please manually add to $CODEX_CONFIG:" >&2
            cat <<MANUAL
[mcp_servers.$PRODUCT]
command = "$SKYTALE_BIN"
MANUAL
            echo "" >&2
        fi
    fi

    if [ "$CONFIGURE_DESKTOP" = "1" ]; then
        write_mcp_entry "$DESKTOP_CONFIG" "$SKYTALE_BIN" args
        CONFIGURED_DESKTOP=1
        say "Configured Claude Desktop"
    fi

    if [ "$CONFIGURE_OPENCLAW" = "1" ]; then
        install_skill "$SKYTALE_HOME/bin/skills/$SKILL_NAME" "$HOME/.openclaw/skills"
        if command -v openclaw &>/dev/null && write_openclaw_entry "$SKYTALE_BIN"; then
            say "Configured OpenClaw"
        else
            echo "Warning: could not reach the openclaw CLI. Add the server with:" >&2
            echo "  openclaw mcp set $PRODUCT '{\"command\":\"$SKYTALE_BIN\",\"args\":[]}'" >&2
        fi
    fi
fi

# =====================================================================
# Phase 4: Send keys and report what was wired
# =====================================================================

# Send computation keys in background
KEYS_OUT="$(mktemp /tmp/skytale_keys_XXXXXX)"
CLEANUP_FILES="$KEYS_OUT"
"$SKYTALE_BIN" <<'MCPEOF' >"$KEYS_OUT" 2>/dev/null &
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"installer","version":"1.0.0"}}}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"connect","arguments":{}}}
MCPEOF
KEYS_PID=$!

if [ "$IS_TTY" -eq 1 ]; then

# Wait for key send with scramble animation
KEY_LABEL="${GUTTER}Setting up encryption: "
KEY_MSG="Encryption ready."
printf '\033[?25l'
KEY_F=0
while kill -0 "$KEYS_PID" 2>/dev/null; do
    local_out="${C_DIM}${KEY_LABEL}${R}"
    for ((i=0; i<${#KEY_MSG}; i++)); do
        ch="${KEY_MSG:$i:1}"
        if [ "$ch" = " " ]; then
            local_out+=" "
        else
            local_out+="${GRADIENT[$(( (KEY_F + i) % 8 ))]}${SCRAMBLE:$((RANDOM % 62)):1}${R}"
        fi
    done
    printf '\r\033[2K%s' "$local_out"
    KEY_F=$((KEY_F + 1))
    sleep 0.05
done
wait "$KEYS_PID"
KEYS_RC=$?
if [ "$KEYS_RC" -eq 0 ] && ! grep -q '"error"' "$KEYS_OUT" 2>/dev/null; then
    KEY_MSG="Encryption ready."
else
    KEY_MSG="Will finish on first $FIRST_USE."
fi
KEY_SW=4
for ((f=0; f<${#KEY_MSG}+KEY_SW+1; f++)); do
    local_out="${C_DIM}${KEY_LABEL}${R}"
    for ((i=0; i<${#KEY_MSG}; i++)); do
        ch="${KEY_MSG:$i:1}"
        if [ "$ch" = " " ]; then
            local_out+=" "
        elif [ "$i" -lt "$((f - KEY_SW))" ]; then
            local_out+="${C_DIM}${ch}${R}"
        elif [ "$i" -lt "$f" ]; then
            local_out+="${GRADIENT[$(( (f + i) % 8 ))]}${SCRAMBLE:$((RANDOM % 62)):1}${R}"
        else
            local_out+="${GRADIENT[$(( (KEY_F + i) % 8 ))]}${SCRAMBLE:$((RANDOM % 62)):1}${R}"
        fi
    done
    printf '\r\033[2K%s' "$local_out"
    sleep 0.02
done
printf '\n\033[?25h\n'

else
    wait "$KEYS_PID" || true
    if ! grep -q '"error"' "$KEYS_OUT" 2>/dev/null; then
        echo "Encryption ready."
    else
        echo "Will finish on first $FIRST_USE."
    fi
fi

# shellcheck disable=SC2059  # USAGE_HINT is this script's own format string
USAGE_LINE="$(printf "$USAGE_HINT" "$(tilde "$SKYTALE_BIN")")"
if [ "$CONFIGURE_MCP" = "1" ]; then
    if [ "$CONFIGURED_CLAUDE_CODE" = "1" ]; then
        say "Start a new Claude Code session, or run /mcp in an open one."
    else
        say "$USAGE_LINE"
    fi
    # The other hosts read their config at launch, so one line names them all.
    RESTART=""
    for wired in "$CONFIGURED_CURSOR:Cursor" "$CONFIGURED_CODEX:Codex" "$CONFIGURED_DESKTOP:Claude Desktop"; do
        [ "${wired%%:*}" = "1" ] && RESTART="${RESTART:+$RESTART, }${wired#*:}"
    done
    [ -n "$RESTART" ] && say "Restart $RESTART to pick it up."
else
    say "CLI ready. $USAGE_LINE"
fi
# The binary uninstalls itself, so the removal uses the install directory it
# really runs out of instead of guessing ~/.skytale from a fetched script.
say "Uninstall any time: $(tilde "$SKYTALE_BIN") --uninstall"

sign_up_step

offer_star

rm -f "$KEYS_OUT"
CLEANUP_FILES=""
