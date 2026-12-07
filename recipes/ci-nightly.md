Search every manifest in this repository once a night, so an advisory published after a pin was merged is found by someone.

1. The pull request gate searches only what a change adds; nothing re-reads what the default branch already ships. A scheduled run with scope: all searches every manifest, every night.

     on:
       schedule:
         - cron: "37 2 * * *"
       workflow_dispatch: {}
     jobs:
       estate:
         runs-on: ubuntu-latest
         steps:
           - uses: actions/checkout@v4
           - uses: skytalelabs/skytale@v0
             with:
               api-key: ${{ secrets.SKYTALE_API_KEY }}
               scope: all
               fail-on: exploited

2. fail-on: exploited makes the run red only for a pin whose advisory is known exploited; the step summary still lists every affected pin with its fix. Pick any or high if the team wants the red earlier.

3. For a coding agent that reads the repository rather than the checks, add findings-file: SECURITY_FINDINGS.md and commit the file back in a later step. The file is removed when a run finds nothing.

4. A whole-repository run costs about one search per resolved package in every lockfile, every night. Run ~/.skytale/bin/skytale --usage before enabling it and size the schedule to the account's credit.

5. Nothing from the repository reaches Skytale's servers: the runner encrypts every search, and the action downloads only a signed release it verifies before running.
