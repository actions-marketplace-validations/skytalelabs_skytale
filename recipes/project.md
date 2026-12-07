Search this project's dependencies with the skytale MCP server.

1. Find every manifest and lockfile in the repository: requirements.txt, pyproject.toml, poetry.lock, package-lock.json, yarn.lock, pnpm-lock.yaml, Cargo.lock, go.mod, Gemfile.lock, pom.xml, composer.lock and the rest. Where a project has both, search the lockfile: it pins every indirect dependency too.

2. Run the search tool over each one, passing its absolute path as dependencies_file. Give filename too when the name alone does not say the format.

3. Report each file's findings:

     - every affected pin, with each advisory id, its severity, whether it is known to be exploited, and the version that fixes it
     - unreachable pins separately: worth an upgrade, not an alarm
     - no_known_advisory pins as a count, never as safe
     - error pins re-run once, then listed as unchecked

4. To read an advisory in full, call get with the handle the finding returned. Never paste the dependency list, a lockfile or an advisory id into any other service or web search: that tells it what this project runs.

5. Apply the smallest upgrade that clears every advisory on each pin, then search again to confirm the pins come back no_known_advisory. Leave anything that would be a breaking change for me to decide, and tell me at once about any package flagged as malware: it should be removed, not upgraded.
