Which of these findings can our code actually reach? Rank them with the skytale MCP server.

1. Collect the package functions this code calls: grep the imports and call sites, or run search with code_file over the entry points and take the packages from its rows. Qualify each as package.symbol (requests.get, yaml.load, PIL.Image.open).

2. Run search over the lockfile with dependencies_file and symbols set to that comma-separated list. An advisory that names only functions the code never calls comes back unreachable; omit symbols and nothing is reported unreachable.

3. Report affected pins first, then unreachable pins separately and lower: still worth an upgrade, not worth an alarm. Each advisory's reachable field says which way it went.

4. Say that reachability is only as good as the symbol list: a function reached through a wrapper or a framework hook is missed unless it is listed. Add symbols and re-run before downgrading anything that handles untrusted input.

5. A dangerous call in our own code (a candidate CWE row from the code search) is a pattern match on the text, not a data-flow result. Report it with its line and say so.
