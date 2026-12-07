Which advisory snapshot did this search run against? Make the report traceable with the skytale MCP server.

1. Run the search as usual (search with dependencies_file). Then call info once: it names the index snapshot id, the advisory pull digest, when the feeds were fetched, and whether that snapshot has a signed record in the public ledger. It is static for the session, so one call covers every search in it.

2. Quote that line at the top of the report, so the findings are tied to one dataset and a second run against the same snapshot is expected to say the same thing.

3. Read the report's notes array. A note is about the run itself, for example that the index this answer came from has no signed record in the public ledger, so the answer has no independent reference. Quote it beside the report.

4. In a SARIF log the same note arrives under runs[].invocations[].toolExecutionNotifications; on the command line, skytale search file --json carries it in the document.

5. For a clean report this matters most: "no advisory matched in snapshot X, fetched at T" is a claim someone can re-check; "clean" alone is not.
