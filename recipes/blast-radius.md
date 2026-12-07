Which of our services are exposed to CVE-2025-7783? Answer with the skytale MCP server, without the advisory id leaving this machine.

1. Skytale has no search by advisory id, by design: nothing leaves the machine that says what we are looking for. The report is one run per lockfile and a join done here.

2. Enumerate the units: every lockfile and SBOM in the repository (git ls-files against the formats Skytale reads: package-lock.json, yarn.lock, pnpm-lock.yaml, Cargo.lock, go.sum, poetry.lock, uv.lock, Gemfile.lock, composer.lock, a CycloneDX or SPDX JSON SBOM, and the rest), or one checkout per repository. Record the service, team or deploy target each belongs to, from its path or from the mapping I give you.

3. Call get_usage once: a run costs about one search per resolved package, per lockfile.

4. Run the search tool over each unit with dependencies_file set to its absolute path, at the default depth. Keep every report.

5. Build the join in memory: for every affected pin, every advisory id and every alias, record the service, package, version, relationship, via path, fixed_in and exploitation signals.

6. Filter on the id I named and its aliases. Report a table: advisory, severity and exploitation, service, package, version, how it gets in (direct with file and line, or indirect via its path), fix. Services that share a pin and a path are one fix: say so.

7. If nothing matched, say the estate is not exposed through any searched pin, name the units searched, and list the units with error pins as unchecked, never as clear.

8. For a Python or JavaScript service, pass the package functions its code calls as symbols and run the search again: an advisory naming only functions the service never calls comes back unreachable, which turns "exposed" into "exposed and reachable".
