# Skytale in CI

Where Skytale fits in a delivery pipeline, the configuration for each
place, and the file that implements each step. The [command line guide](CLI.md)
has every flag; the [security model](SECURITY.md) has what the server sees.

Three words used throughout. A **manifest** is a file that lists
packages: a lockfile, an SBOM (a software bill of materials, the list of
what a build contains) or a Dockerfile. A **pin** is one package at one
exact version in a manifest. A **runner** is the machine a pipeline job
runs on.

## Where it fits

| Stage | The question it answers | How |
|---|---|---|
| Before a commit | Does my staged change add a vulnerable package? | A [pre-commit hook](CLI.md#more-examples). |
| Pull request | Does this change add a vulnerable pin, a dangerous call or copied vulnerable code? | [The CI step](#ci-gate-every-pull-request). |
| Merge to the main branch | What did this merge add? | The same step, on `push`. |
| Build | Is anything in the image we just built vulnerable? | [Search the image's SBOM](#cd-gate-a-release-or-a-deploy). |
| Release or deploy | Is anything we are about to ship known to be exploited? | [A whole-repository search the deploy job waits on](#cd-gate-a-release-or-a-deploy). |
| After deploy | Has an advisory been published against something already shipped? | [A nightly search](../recipes/ci-nightly.md). |
| Code scanning | Can the findings appear in the code-scanning tab? | [A SARIF upload](../recipes/ci-sarif.md). |

## CI: gate every pull request

The action is on the GitHub Marketplace as [Skytale Dependency Search](https://github.com/marketplace/actions/skytale-dependency-search). On GitHub Actions, Gitea Actions and Forgejo Actions, one step does it:

```yaml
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
```

The step searches only for the pins the
change adds, marks each vulnerable one on the line that adds it, and fails
the check when one meets your bar. It also scans the source the change
adds (dangerous calls, the packages its new imports name, and code copied
from a library before that library's fix) and marks each finding on its
line. Those scan findings are advisory: they never fail the check.

The `push` trigger searches what each merge adds, and it is also what lets
pull requests share a cache. GitHub lets a pull request read a cache saved
on the default branch and never one saved by another pull request, so
without a run on `main` every new pull request downloads Skytale and makes
its computation keys again.

### The secret

The key in that secret is the one the installer wrote to
`~/.skytale/config` when you installed Skytale. Print it with

    grep '^api_key=' ~/.skytale/config | cut -d= -f2-

and store that value as a repository secret named `SKYTALE_API_KEY` (on
GitHub under Settings, Secrets and variables, Actions; on Gitea Actions
and Forgejo Actions under Settings, Actions, Secrets). Reuse your existing
key: one key covers your machine and your runners, and its searches come
out of one account's credit. `--usage` reports the account's plan, the
share of its credit used and when that credit resets. The plans are at
https://skytalelabs.com/pricing.html.

Two kinds of pull request do not receive that secret, and the step fails
on them with "No api-key given":

- **Dependabot.** GitHub gives a Dependabot pull request its own set of
  secrets. Add `SKYTALE_API_KEY` a second time under Settings, Secrets and
  variables, Dependabot.
- **Forks.** A pull request from a fork gets no secrets at all. Skip the
  job for those by adding this line under `dependencies:`

      if: github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository

### The runner and the version

The step runs on Linux x86_64 and macOS arm64, and needs Node.js and
`openssl` on the runner. GitHub's hosted `ubuntu-latest` has both; a Linux
arm64 runner stops at the install with "No release for".

`@v0` points at the newest release of this major version; a release
tag such as `@v0.0.13` pins one exact release. The workflow runs unchanged on GitHub Actions,
Gitea Actions and Forgejo Actions, hosted or self-hosted. A Gitea Actions or
Forgejo Actions runner configured to resolve bare action names somewhere
other than GitHub needs the full URL form,
`uses: https://github.com/skytalelabs/skytale@v0`, which GitHub Actions
itself does not accept.

### Every input

- `fail-on`: `any` (the default), `high`, `critical`, `exploited` (known
  exploited, or exploitation reported active) or `never`.
- `fail-on-unfixed: false` fails only on advisories that have a fixed
  release; one with no fix yet is still reported but does not fail.
- `scope: all` searches every manifest in the repository instead of the
  change, for a nightly run on `schedule`.
- `base`: the commit the change is judged against. The default is the
  pull request's base, or the commit before a push.
- `home`: where the client keeps its keys. The default is
  `~/.skytale-ci`, and the action caches it between jobs (`actions/cache`,
  which Gitea Actions and Forgejo Actions serve too), so a hosted runner
  downloads the client and makes and uploads its keys once. The key file
  in the cache is bound to your API key: it opens on any runner that holds
  the secret and on none that does not. A rotated key starts a fresh home.
- Outputs `affected`, `exploited` and `scan-findings` give the counts to
  later steps, and `status` the verdict: `0` when nothing met `fail-on`,
  `1` when a finding did, `2` when a pin could not be checked, empty when
  the search did not finish. Gate on `status` with `continue-on-error` on
  the step, so a run that never finished still fails your check.
- `findings-file`: a path in the checkout to write the findings to as
  Markdown, addressed to a coding agent. The file is removed when a run
  finds nothing.

### What the step runs

[`action.yml`](../action.yml) is the whole step. It runs four things in
order, and each is short enough to read:

1. [`ci/cache_key.sh`](../ci/cache_key.sh) names the cache that holds the
   client and its keys. The name carries a hash of your API key, so a
   rotated key restores nothing.
2. [`ci/install.sh`](../ci/install.sh) downloads the release and checks its
   signature against [`ci/release.pub`](../ci/release.pub) before anything
   downloaded runs. Your API key never reaches this script.
3. [`ci/search.mjs`](../ci/search.mjs) starts the client and asks it to
   search. `auditAll` takes the diff of the manifests from the merge base,
   `annotation` writes each comment, and `exitStatus` decides the result
   from `fail-on`.
4. [`ci/scan.mjs`](../ci/scan.mjs) does the same for the source files the
   change adds.

Inside the client, the request arrives at
[`src/host/skytale_mcp_router.c`](../src/host/skytale_mcp_router.c), each
search is encrypted by
[`src/crypto/encryption.cpp`](../src/crypto/encryption.cpp), and it leaves
the runner through
[`src/egress/http_egress.c`](../src/egress/http_egress.c), the one place
the client sends anything.
[`src/egress/ciphertext_seal.c`](../src/egress/ciphertext_seal.c) refuses
any body that is not your own encryptor's output, so no package name or
line of your code leaves the runner readable.

Nothing downloaded runs before its signature is checked, so no script
from our servers runs on your runner. Pin the action to a commit to
freeze the release key and the install logic in code you have read.

### Any other CI system

Where there is no action to call, a job drives the command line. This is
the whole pattern, with `$BASE` the branch the change merges into:

```bash
export SKYTALE_HOME="$PWD/.skytale" SKYTALE_NO_UPDATE=1
curl -fsSL https://skytalelabs.com/install.sh -o /tmp/skytale-install.sh
bash /tmp/skytale-install.sh --key "$SKYTALE_API_KEY" --cli-only
"$SKYTALE_HOME/bin/skytale" --known-answers
git diff "origin/$BASE"...HEAD > /tmp/change.diff
"$SKYTALE_HOME/bin/skytale" --diff /tmp/change.diff --ci --fail-on high
```

[`install.sh`](../install.sh) checks the release signature before it
installs, and `--known-answers` proves the install returns correct
answers before you trust a clean result. Give the job the full history
(not a shallow clone), so the diff is the change and nothing wider.

Ready-made jobs: [GitLab CI](../recipes/ci-gitlab.md),
[Bitbucket Pipelines](../recipes/ci-bitbucket.md) and
[Azure Pipelines](../recipes/ci-azure.md).

### The exit status

Every pipeline gate reads the same three values.

| Status | Meaning | What the pipeline should do |
|---|---|---|
| 0 | Nothing affected. | Continue. |
| 1 | A finding met `--fail-on`. | Stop. |
| 2 | The search could not complete. | Stop. Unchecked is not clean. |

## CD: gate a release or a deploy

A pull request gate checks what a change adds. A deploy gate checks
everything about to ship, on the day it ships, because an advisory can be
published against a pin long after it merged. `fail-on: exploited` is the
usual bar here: it stops a release only for a vulnerability known to be
exploited, and still lists every other finding with its fix.

**The repository at the release tag.** The deploy job waits on the search:

```yaml
on:
  push:
    tags: ['v*']
jobs:
  search:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: skytalelabs/skytale@v0
        with:
          api-key: ${{ secrets.SKYTALE_API_KEY }}
          scope: all
          fail-on: exploited
  deploy:
    needs: search
    runs-on: ubuntu-latest
    steps:
      - run: ./deploy.sh
```

**The image you built.** A lockfile lists what you asked for; an image
also holds what its base image brought. List the image's contents with an
SBOM tool, then gate on the list before you push or deploy the image:

```bash
syft "$IMAGE" -o cyclonedx-json > image.cdx.json
"$SKYTALE_HOME/bin/skytale" --dependencies image.cdx.json --ci --fail-on exploited
```

**After the deploy.** A [nightly search](../recipes/ci-nightly.md) with
`scope: all` finds an advisory published after the release went out.

Three things keep a release pipeline predictable:

- **A fixed client.** `SKYTALE_NO_UPDATE=1` holds the installed version
  for the run. The action sets it itself. Pin the action to a commit to
  freeze the install logic and the release key as well.
- **A known cost.** A whole-repository or image run is one search per
  package. Run `skytale --usage` before you schedule one.
- **A record of what was checked.** `--json` or `--sarif` writes the
  report to keep with the release.
  [recipes/snapshot.md](../recipes/snapshot.md) ties it to the snapshot of
  the advisory data the answer came from.
