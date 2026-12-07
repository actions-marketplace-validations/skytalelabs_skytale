Install Skytale on this machine and wire it into this agent.

1. Searching needs a key, and a key needs an email. Ask the user to sign up at https://skytalelabs.com/skytale/ and open the link they are mailed: the page shows their key. It is free, with a one-off credit and no card.

2. Install with that key (needs curl and openssl; macOS arm64 or Linux x86_64; not as root):

     curl -fsSL https://skytalelabs.com/install.sh | bash -s -- --key THEIR_KEY

   It downloads the signed release, verifies the signature against the key in ci/release.pub, installs to ~/.skytale, adds the skytale MCP server to Claude Code and to Cursor, Codex CLI and Claude Desktop where found, and installs the skytale skill.

3. Verify:

     ~/.skytale/bin/skytale --version
     ~/.skytale/bin/skytale --known-answers   # exits 0 when the index answers correctly
     ~/.skytale/bin/skytale --usage           # the account's allowance

4. Tell the user to start a new agent session: MCP servers load at session start, so the search tool appears next session.

5. For CI, the key is the api_key= line of ~/.skytale/config; store it as the SKYTALE_API_KEY secret and use skytalelabs/skytale@v0. Reuse this key rather than signing up again.

Every search Skytale sends is encrypted on this machine; no package name leaves it in plaintext. Nothing else to configure.
