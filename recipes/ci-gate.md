Fail CI if a pull request adds a vulnerable dependency. Set it up with the skytale CI action.

1. The key: the api_key= line of ~/.skytale/config on the machine where Skytale is installed (grep '^api_key=' ~/.skytale/config | cut -d= -f2-). Store it as a repository secret named SKYTALE_API_KEY. Reuse this key rather than registering a second one; one key covers the machine and the runners.

2. Add the workflow. It searches only the pins the change adds, scans only the source the change adds, comments on the line that adds each finding, and fails on the bar fail-on sets: any (default), high, critical, exploited (known exploited, or exploitation reported active) or never.

     on:
       pull_request:
       push:
         branches: [main]
     jobs:
       dependencies:
         runs-on: ubuntu-latest
         steps:
           - uses: actions/checkout@v7
             with:
               fetch-depth: 0
           - uses: skytalelabs/skytale@v0
             with:
               api-key: ${{ secrets.SKYTALE_API_KEY }}
               fail-on: high

   fetch-depth: 0 gives the action the merge base, so a shallow clone does not widen the diff. The push trigger searches what each merge adds and saves the cache every pull request reads; without it each new pull request downloads Skytale and makes its keys again.

3. The same file runs unchanged on GitHub Actions, Gitea Actions and Forgejo Actions. A Gitea Actions or Forgejo Actions runner that resolves bare action names somewhere other than GitHub needs the URL form: uses: https://github.com/skytalelabs/skytale@v0.

4. Dependabot pull requests read their own secrets: add SKYTALE_API_KEY again under Settings, Secrets and variables, Dependabot. A pull request from a fork gets no secrets and fails with "No api-key given"; docs/CI.md has the if: line that skips the job for forks.

5. Source-scan findings (dangerous calls, affected imports, copied vulnerable library code) are advisory: they are commented but never fail the step. The outputs affected, exploited and scan-findings carry the counts to later steps, and status the verdict (0 clean, 1 a finding met fail-on, 2 a pin unchecked, empty when the search did not finish).

6. Pin the action to a commit when you want the install logic frozen in code you have read; @v0 follows the newest release of this major version.

7. Open a pull request that adds a known-vulnerable pin (requests==2.19.0 in a requirements.txt will do) and confirm the check fails with a comment on that line, then revert it.
