# Install Skytale

Skytale runs on macOS (Apple silicon) and Linux (x86_64). The installer
needs `curl` and `openssl`, and does not run as root.

## Install

**1. Run the installer.**

```bash
curl -fsSL https://skytalelabs.com/install.sh | bash
```

It checks the release signature, installs to `~/.skytale`, and adds
Skytale to Claude Code, Cursor, Codex CLI and Claude Desktop. For any other
MCP host, see [Connecting an MCP host yourself](AGENT.md#connecting-an-mcp-host-yourself).

**2. Enter your email** when it asks, then open the link we email you:
that puts this install's key on your account. If you skipped the question,
add your email any time:

```bash
curl -fsSL https://skytalelabs.com/install.sh | bash -s -- --email you@company.com
```

**3. Start a new agent session.** Skytale is now one of its tools.

From here: [your coding agent](AGENT.md), [the command line](CLI.md) or
[CI](CI.md).

## Read the installer first

Download the script, read it, then run the copy you read:

```bash
curl -fsSL https://skytalelabs.com/install.sh -o install.sh
less install.sh
bash install.sh
```

## Check it works

```bash
~/.skytale/bin/skytale --version
~/.skytale/bin/skytale --known-answers   # exits 0 when the index answers correctly
~/.skytale/bin/skytale --usage           # the plan and the credit left
```

## Verify a release

Every release is signed, and the installer and the updater check the
signature before unpacking anything. To run the same check yourself, see
[what Skytale will install](SECURITY.md#self-update-what-skytale-will-install).

## Uninstall

```bash
~/.skytale/bin/skytale --uninstall
```

When the binary is gone, this does the same:

```bash
curl -fsSL https://skytalelabs.com/uninstall.sh | bash
```
