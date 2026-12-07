Check what our dependencies depend on, three levels down, with the skytale MCP server.

1. Prefer the lockfile or SBOM to the manifest: it names every resolved package, while the depth walk from a hand-written manifest (requirements.txt, pom.xml, vcpkg.json) reaches only the pins whose dependency record the index holds.

2. Call get_usage first.

3. Run search with dependencies_file set to the lockfile's absolute path and depth 3. The default is 2; 0 checks only the lines the file holds.

4. Read summary.expanded: how many pins the walk reached beyond the file. Each expanded pin carries depth, and an affected one carries via, the shortest path from a dependency the project declares.

5. Report affected pins in the report's order, with the via path for each indirect one. Fix the affected package itself where the ecosystem allows (an npm overrides entry, a Python constraint, a Cargo patch, a Maven dependencyManagement entry): via says where a pin comes from, not what to upgrade, and its parent often cannot reach the fix.
