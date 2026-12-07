Check this vendored C file for known vulnerable library code, with the skytale MCP server.

1. Run search with code_file set to the file's absolute path and thorough true. The file is fingerprinted here (the text never leaves the machine) and the fingerprints are checked against known vulnerable library code. Without thorough a whole file sends a sample, and the report's first line says the shortest copied fragment that sample is guaranteed to find.

2. No import is needed: a vulnerable library code row names the package whose code the file contains and the advisory it predates, whether or not anything includes or imports that package.

3. For a row, call get with its handle (part lead) for the advisory, and expand with edge fix_commit for the commit that fixed it. Compare the vendored code against that commit and say whether the fix is present.

4. A single matching fingerprint is never a finding. A clean answer means no copied vulnerable fragment of that length was found; it does not mean the file is safe.

5. For a whole vendored directory, one call per file with code_file; a Go, Java, Ruby or other file whose imports are not read is still fingerprinted.

6. If the file matches, the fix is to update the vendored copy to a release at or after the fix commit, or apply the commit itself, and re-run the search to confirm the row is gone.
