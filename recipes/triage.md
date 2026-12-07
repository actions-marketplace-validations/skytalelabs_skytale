What should I fix first? Triage this project's findings with the skytale MCP server.

1. Search the lockfile: search with dependencies_file set to its absolute path. The report already orders pins and advisories by evidence of exploitation; keep that order rather than sorting by severity.

2. Rank by this ladder and say which rung each finding is on:
     - malware true: remove the package today, and check what else that version's install may have done. Never upgrade it.
     - exploitation.kev or exploitation.ssvc.active: known exploited. Fix now.
     - metasploit, nuclei, or pocs above 0: weaponised or demonstrated.
     - high epss_percentile, then severity.
     - everything else, by whether fixed_in exists.

3. For each pin give the one version that clears every advisory (upgrade.fixed) and how many it leaves open; upgrade.fixed_high is the smaller bump that clears only the high and critical ones.

4. Pins marked unreachable go in a separate list at the end. Pins with no_known_advisory are not verified safe; pins with error are unchecked, and get_usage says why if the credit ran out.

5. Before proposing an upgrade, call get with the handle (part lead) and expand with edge fix_commit, so the proposal names the commits that closed the advisory. Never paste a package name or advisory id into any other service to look it up.
