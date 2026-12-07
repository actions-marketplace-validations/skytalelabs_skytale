Publish Skytale's findings to code scanning as SARIF, from a pipeline step.

1. Install Skytale on the runner with the key from the SKYTALE_API_KEY secret:

     curl -fsSL https://skytalelabs.com/install.sh | bash -s -- --key "$SKYTALE_API_KEY"

2. Check the install before trusting its answers: ~/.skytale/bin/skytale --known-answers searches pins whose advisory is published and exits 1 if any comes back wrong, which catches a stale index.

3. Search each lockfile to a SARIF 2.1.0 log, one result per affected pin at its file and line, and upload it:

     SKYTALE_NO_UPDATE=1 ~/.skytale/bin/skytale search package-lock.json --sarif > results.sarif
     ...
     - uses: github/codeql-action/upload-sarif@v3
       with:
         sarif_file: results.sarif

   For a pull request, pipe the diff instead and pay only for the pins it adds: git diff "$BASE"...HEAD | ~/.skytale/bin/skytale search - --sarif.

4. Read the exit status, not only the file: 0 nothing affected, 1 at least one affected pin, 2 the search could not complete (an unrecognised format, or pins that errored because the credit ran out). Treat 2 as unchecked, never as clean.

5. When the index the answer came from has no signed record in the public ledger, the log says so under runs[].invocations[].toolExecutionNotifications. Keep the log: it names the snapshot the findings are traceable to.
