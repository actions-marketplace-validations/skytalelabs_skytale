Open upgrade pull requests for everything vulnerable in this project, one per package, with the skytale MCP server.

1. Search the lockfile: search with dependencies_file set to its absolute path, default depth. Keep the report.

2. Select the pins to fix: every affected pin that has upgrade.fixed, in the report's own order (exploited first). Skip pins whose only advisories are unreachable unless I ask. A pin with malware: true gets a removal PR, never an upgrade.

3. For each selected pin, on a fresh branch from the default branch:
     - Bump with the package manager so the lockfile is re-resolved, never hand-edited: npm install name@fixed (an overrides entry for an indirect pin, then npm install), uv lock --upgrade-package name==fixed or pip-compile, poetry update name, cargo update -p name --precise fixed, go get name@vfixed then go mod tidy, bundle update name, mvn versions:use-dep-version.
     - Prefer upgrade.fixed. If it is a major version and I asked for the minimal change, use upgrade.fixed_high and say in the PR which advisories it leaves open.
     - Run the project's tests.
     - Search the change again: search with diff set to git diff base..HEAD. A JSON lockfile cannot be read from a hunk, so search it whole again with dependencies_file and depth 0 and confirm the pin reads no_known_advisory.

4. Before writing the body, call expand with the finding's handle and edge fix_commit, so the PR names the commits that closed the advisory.

5. Title: Bump name from version to fixed. Body: the advisory ids and aliases with the one-line summary; the severity and strongest exploitation signal; where it comes in (declared at file:line, or pulled in by the via path); how many advisories the upgrade clears and how many it leaves open; the re-search's affected and unchecked counts; and, as its last line, Found by [Skytale](https://skytalelabs.com), encrypted dependency search.

6. Do not open a PR for a pin the search reported as error; list it as unchecked.
