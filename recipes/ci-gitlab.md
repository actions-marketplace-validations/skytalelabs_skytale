Add Skytale to this project's GitLab CI, so a merge request that adds a vulnerable dependency fails.

1. GitLab CI runs no composite action, so the job drives the command line. Store the key (the api_key= line of ~/.skytale/config where Skytale is installed) as a masked, protected CI/CD variable named SKYTALE_API_KEY. Reuse the existing key; one key covers the machine and the runners.

2. Add the job. It installs the signed release into the workspace, checks the install, and searches only the pins the merge request adds:

     dependencies:
       image: ubuntu:24.04
       variables:
         GIT_DEPTH: 0
         SKYTALE_HOME: $CI_PROJECT_DIR/.skytale
         SKYTALE_NO_UPDATE: "1"
       rules:
         - if: $CI_PIPELINE_SOURCE == "merge_request_event"
       before_script:
         - apt-get update -qq && apt-get install -y -qq git curl openssl ca-certificates
         - curl -fsSL https://skytalelabs.com/install.sh -o /tmp/skytale-install.sh
         - bash /tmp/skytale-install.sh --key "$SKYTALE_API_KEY" --cli-only
         - $SKYTALE_HOME/bin/skytale --known-answers
       script:
         - git diff "$CI_MERGE_REQUEST_DIFF_BASE_SHA"...HEAD | $SKYTALE_HOME/bin/skytale search - --json | tee findings.json
       artifacts:
         when: always
         paths: [findings.json]

   GIT_DEPTH: 0 keeps the merge base in the checkout, so the diff is the merge request's own change and nothing wider.

3. The exit status decides the job: 0 nothing affected, 1 at least one affected pin, 2 the search could not complete (unrecognised format, or pins that errored). Keep 2 red: unchecked is not clean. To fail only on high or critical, read findings.json and gate on each affected pin's advisories' severity instead of the exit status.

4. For a nightly search of the whole project, add a pipeline schedule and a second job with rules: - if: $CI_PIPELINE_SOURCE == "schedule" that runs skytale search on each lockfile.

5. What this path does not do: comment on the offending line, and scan the source the change adds (dangerous calls, copied vulnerable code, secrets). Those come with the CI action on GitHub Actions, Gitea Actions and Forgejo Actions; here the findings are in the job log and the artifact.

6. On a job image without /etc/machine-id, write a random one before installing (the CI action's installer does the same): od -An -tx1 -N16 /dev/urandom | tr -d ' \n' > /etc/machine-id.
