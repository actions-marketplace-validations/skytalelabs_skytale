Search this lockfile with the skytale MCP server.

1. Give the search tool the lockfile's absolute path as dependencies_file; Skytale reads it here, so a lockfile of thousands of lines never passes through the conversation. Add filename when the name alone does not say the format.

2. Call get_usage first for a large one: the run costs about one encrypted search per resolved package, plus one per package each depth level reaches (default 2).

3. Read summary first: pins, affected, exploited, unreachable, no_known_advisory, error, skipped, expanded, direct and indirect. If error is above zero, say which pins were not checked and why (usage limit reached is the usual reason). Quote note if it is present.

4. A lockfile names every package the resolve settled on, so indirect dependencies are searched too. Where the format states who requires what (package-lock.json, Cargo.lock, poetry.lock, uv.lock, Gemfile.lock, a CycloneDX SBOM with a dependency section) an indirect finding carries via, the shortest path from a dependency the project declares; where it only lists resolved versions (yarn.lock, pnpm-lock.yaml, bun.lock, go.sum, gradle.lockfile) relationship reads unknown and there is no path.

5. Report in the report's own order: malware, then exploited pins, then affected by severity, then unreachable, then the count for no_known_advisory. For each affected pin: name, version, direct or indirect with its via path, the advisory ids and aliases with the one-line summary, the strongest exploitation signal, and upgrade.fixed with how many advisories it leaves open.

6. Fix the affected package itself (an npm overrides entry, a Python constraint, cargo update -p, a Maven dependencyManagement entry), never its parent, and re-run with depth 0 to confirm the pin reads no_known_advisory, which means no published advisory matched, not safe.
