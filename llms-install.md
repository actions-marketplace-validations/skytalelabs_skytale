# Installing Skytale as an MCP server

These steps are for an AI agent adding Skytale to an MCP host.

1. Add this stdio server to the host's MCP settings. It needs Node.js 18 or later, on macOS or Linux:

   ```json
   {
     "mcpServers": {
       "skytale": {
         "command": "npx",
         "args": ["-y", "skytale"]
       }
     }
   }
   ```

2. Restart the host or reload its MCP servers. The first start installs the scanner to `~/.skytale` and checks the release signature.

3. Searching needs a key, free and with no card. If the user has one, set it as `SKYTALE_API_KEY` in the server's `env`. Otherwise ask for their email, tell them that signing up accepts the [terms](https://skytalelabs.com/terms.html?c=llms) and the [privacy policy](https://skytalelabs.com/privacy.html?c=llms), and call the `signup` tool. It mails them a 6-digit code: ask them for it and call `signup_code`, which saves the key.

4. Check it works: call `search` with `dependencies: "flask==2.0.0"` and `filename: "requirements.txt"`. The answer names flask as affected. Then call `news` with `names: "openssl, nginx"` for the last 30 days of security news about them.
