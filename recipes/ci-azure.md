Add Skytale to this project's Azure Pipelines, so a pull request that adds a vulnerable dependency fails.

1. Store the key (the api_key= line of ~/.skytale/config where Skytale is installed) as a secret pipeline variable named SKYTALE_API_KEY. A secret variable is not exported to scripts on its own; the step maps it in under env. Reuse the existing key.

2. Add the pipeline. fetchDepth: 0 keeps the merge base; the target branch arrives as `refs/heads/<name>` and is trimmed before the diff:

     pr:
       branches:
         include: ['*']
     pool:
       vmImage: ubuntu-latest
     steps:
       - checkout: self
         fetchDepth: 0
       - bash: |
           set -e
           curl -fsSL https://skytalelabs.com/install.sh -o /tmp/skytale-install.sh
           export SKYTALE_HOME="$(Build.SourcesDirectory)/.skytale" SKYTALE_NO_UPDATE=1
           bash /tmp/skytale-install.sh --key "$SKYTALE_API_KEY" --cli-only
           "$SKYTALE_HOME/bin/skytale" --known-answers
           TARGET="${SYSTEM_PULLREQUEST_TARGETBRANCH#refs/heads/}"
           git fetch -q origin "$TARGET"
           git diff "origin/$TARGET"...HEAD | "$SKYTALE_HOME/bin/skytale" search - --json | tee findings.json
         displayName: Search the dependencies the pull request adds
         env:
           SKYTALE_API_KEY: $(SKYTALE_API_KEY)
       - publish: findings.json
         artifact: dependency-findings
         condition: always()

3. The exit status decides the step: 0 nothing affected, 1 at least one affected pin, 2 the search could not complete. Keep 2 red: unchecked is not clean.

4. For a nightly whole-repository search, add a schedules: block with cron and a step running skytale search on each lockfile, or --sarif and publish the log.

5. This path reports in the step log and the artifact. A comment on the offending line and the source scan (dangerous calls, copied vulnerable code, secrets) come with the CI action on GitHub Actions, Gitea Actions and Forgejo Actions.
