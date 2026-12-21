# Skytale in your coding agent

The [command line guide](CLI.md) covers the command line and the
[CI guide](CI.md) the CI step.

## Install

One line installs it, and asks for your email:

```bash
curl -fsSL https://skytalelabs.com/install.sh | bash
```

Or hand the job to your agent, which can read what it is installing
before it runs anything. Paste this:

```text
Download https://skytalelabs.com/install.sh and read it. Tell me what
it does, then run it and check the install works.
```

Either way the installer checks the release signature before unpacking
anything. [Install](INSTALL.md) has checking the install, verifying a
release yourself and uninstalling.

Or add it from your agent's own plugin or extension manager. Skytale
installs itself the first time it starts, and your agent can sign you
up for a free key:

| Agent | How |
|---|---|
| Claude Code plugin (the MCP server and the skill) | `/plugin marketplace add skytalelabs/skytale`, then `/plugin install skytale@skytale` |
| Gemini CLI | `gemini extensions install https://github.com/skytalelabs/skytale` |
| Cursor | [Add Skytale to Cursor](https://cursor.com/en/install-mcp?name=skytale&config=eyJjb21tYW5kIjoibnB4IiwiYXJncyI6WyIteSIsInNreXRhbGUiXX0=) |
| VS Code | [Install Skytale in VS Code](https://insiders.vscode.dev/redirect/mcp/install?name=skytale&config=%7B%22command%22%3A%22npx%22%2C%22args%22%3A%5B%22-y%22%2C%22skytale%22%5D%7D) |
| Kiro | [Add Skytale to Kiro](https://kiro.dev/launch/mcp/add?name=skytale&config=%7B%22command%22%3A%22npx%22%2C%22args%22%3A%5B%22-y%22%2C%22skytale%22%5D%7D) |
| Any MCP host | `npx -y skytale` as a stdio server |

## What to ask

The installer adds Skytale as an MCP server to Claude Code, and to
Cursor, Codex CLI and Claude Desktop where it finds them; start a new
session and it is there. Ask in plain words and the agent picks the tool:

- "Search this project's dependencies." It calls `search` with
  `dependencies` on each manifest, lockfile, SBOM or Dockerfile.
- "Is anything `app.py` imports vulnerable at the versions we pin?" It
  calls `search` with `code` and the manifest beside it.
- "Check this pull request before I merge it." It calls `search` with
  `diff`, which covers only what the change adds.
- "What is GHSA-xxxx-xxxx-xxxx and how do I fix it?" It calls `get` for
  the advisory a finding names, then `expand` for its aliases, weakness
  classes and fix commits.
- "Any security news about nginx, openssl or tailscale this week?" It
  calls `news` with those names.
- "How much credit is left?" It calls `get_usage`.
- "Which snapshot did that search run against?" It calls `info`.

More things to ask, each one search:

- "Is `lodash 4.17.20` vulnerable?" The agent writes a one-line manifest
  and calls `search` with `dependencies` and `filename: package.json`.
- "Search only what this branch adds to `Cargo.lock`." `search` with
  `dependencies` and the main branch's copy as `base`.
- "We only call `yaml.safe_load`. Does the PyYAML advisory reach us?"
  `search` with `dependencies` and `symbols: yaml.safe_load`.
- "Check the image we build." `search` with `dependencies` on the
  `Dockerfile`.
- "Was `vendor/zlib/inflate.c` copied from a vulnerable release?"
  `search` with `code` and `thorough`.
- "Give me a SARIF file for the code-scanning tab." `search` with
  `dependencies` and `format: sarif`.

## What each tool takes

`search` takes exactly one of `dependencies`, `code` or `diff`, and the
rest refine it. Each argument has a command-line flag of the same meaning,
listed under [Every flag](CLI.md#every-flag).

| Argument | What it is |
|---|---|
| `dependencies` | The text of a manifest, lockfile, SBOM or Dockerfile. Every exact pin in it is checked. |
| `dependencies_file` | The same, as a path the client reads. |
| `code` | The text of one source file: the packages it imports, and code copied from a library before that library's fix. |
| `code_file` | The same, as a path the client reads. |
| `diff` | A unified diff: only what its added lines introduce, manifests as dependencies and source as code. |
| `base` | The manifest's previous version. Only the pins this version adds are searched. |
| `filename` | The file's name, when the contents alone do not say the format or the language. |
| `language` | With `code`: `python`, `javascript`, `rust`, `c` or `cpp`. |
| `symbols` | Comma-separated `package.symbol` names your code calls. An advisory about any other function comes back unreachable. |
| `depth` | How far to follow past the packages the file names, from 0 to 8. |
| `thorough` | With `code`: every fingerprint of the file instead of a sample. |
| `data_files` | With `code`: also check a file that reads as data for secrets. |
| `format` | `json` (the default) or `sarif`, for a dependencies search. |

The other tools:

| Tool | What it takes | What it returns |
|---|---|---|
| `get` | The `handle` of an advisory a finding returned, and a `part`: `full`, `lead` or `section:<n>`. | The advisory's text. |
| `expand` | A `handle` and an `edge`: `advisory`, `cwe` or `fix_commit`. | Its ids and aliases, its weakness classes, or the commits that fixed it. |
| `news` | `names`: products, packages or CVE ids, one a line or comma separated. | Threat intelligence for that stack: the news of the last 30 days that mentions them, newest first. |
| `get_usage` | Nothing. | The plan, the share of credit used and when it resets. |
| `info` | Nothing. | How the search is kept private, and which snapshot of the advisory data it ran against. |
| `health` | Nothing. | Whether the service answers, and how fast. |
| `connect` | Nothing. | The state of the encrypted session; the first search sets it up without being asked. |
| `signup` | `email`: the user's address, asked for first. | Skytale mails a 6-digit code there. Signing up sends your email and that code. |
| `signup_code` | `code`: the 6-digit code from the email. | The API key, saved to this machine's Skytale config; restart the MCP server to use it. |

A handle opens only in the session that issued it, so `get` and `expand`
follow the search that returned the finding.

To have an agent do the install for you, paste it `recipes/install.md`.
The other files in `recipes/` are longer jobs written the same way: an
upgrade pull request per vulnerable package, a blast radius report, a
triage by exploitation signals, a container search.

## Connecting an MCP host yourself

The installed binary is the MCP server: started with no arguments it
speaks MCP over stdio. The installer adds one entry named `skytale` to
each host it finds:

| Host | File |
|---|---|
| Claude Code | `~/.claude.json` |
| Cursor | `~/.cursor/mcp.json` |
| Codex CLI | `~/.codex/config.toml` |
| Claude Desktop | `claude_desktop_config.json` in the app's config folder |

For any other host, or to add the entry by hand, install with
`bash install.sh --cli-only` and point the host at the
binary. Use the full path in place of `~`:

```json
{
  "mcpServers": {
    "skytale": { "command": "/home/you/.skytale/bin/skytale", "args": [] }
  }
}
```

```toml
[mcp_servers.skytale]
command = "/home/you/.skytale/bin/skytale"
```

`--cursor`, `--no-cursor`, `--desktop` and `--no-desktop` override what
the installer detects. To check the connection, ask the agent to call
`health`. `~/.skytale/bin/skytale --uninstall` removes the entries again.
