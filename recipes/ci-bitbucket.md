Add Skytale to this repository's Bitbucket Pipelines, so a pull request that adds a vulnerable dependency fails.

1. Store the key (the api_key= line of ~/.skytale/config where Skytale is installed) as a secured repository variable named SKYTALE_API_KEY. Reuse the existing key rather than registering another.

2. Add a pull request pipeline. Bitbucket clones 50 commits deep by default, so the step fetches the destination branch to have a merge base:

     pipelines:
       pull-requests:
         '**':
           - step:
               name: Dependencies
               image: ubuntu:24.04
               clone:
                 depth: full
               script:
                 - apt-get update -qq && apt-get install -y -qq git curl openssl ca-certificates
                 - curl -fsSL https://skytalelabs.com/install.sh -o /tmp/skytale-install.sh
                 - export SKYTALE_HOME="$BITBUCKET_CLONE_DIR/.skytale" SKYTALE_NO_UPDATE=1
                 - bash /tmp/skytale-install.sh --key "$SKYTALE_API_KEY" --cli-only
                 - $SKYTALE_HOME/bin/skytale --known-answers
                 - git fetch -q origin "$BITBUCKET_PR_DESTINATION_BRANCH"
                 - git diff "origin/$BITBUCKET_PR_DESTINATION_BRANCH"...HEAD | $SKYTALE_HOME/bin/skytale search - --json | tee findings.json
               artifacts:
                 - findings.json

3. The exit status decides the step: 0 nothing affected, 1 at least one affected pin, 2 the search could not complete. Keep 2 red: unchecked is not clean.

4. For a nightly whole-repository search, add a custom pipeline under pipelines: custom: and a schedule for it, running skytale search on each lockfile.

5. This path reports in the step log and the artifact. A comment on the offending line and the source scan (dangerous calls, copied vulnerable code, secrets) come with the CI action on GitHub Actions, Gitea Actions and Forgejo Actions.

6. On an image without /etc/machine-id, write a random one before installing: od -An -tx1 -N16 /dev/urandom | tr -d ' \n' > /etc/machine-id.
