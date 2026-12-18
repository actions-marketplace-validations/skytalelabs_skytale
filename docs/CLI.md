# Skytale on the command line

Install first: see [Install](INSTALL.md). The [agent guide](AGENT.md) covers
the agent tools and the [CI guide](CI.md) the CI step.

The binary your agent runs also searches a file directly: `skytale search <file>`. It
reads what the file is, so one verb covers every case.

## What can be searched

| You give it | Recognised as | What is checked |
|---|---|---|
| Python | `requirements.txt`, `pyproject.toml`, `poetry.lock`, `uv.lock`, `pdm.lock` | Every exact pin, against published advisories. |
| JavaScript | `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock` | The same. |
| Rust, Go | `Cargo.lock`, `go.mod`, `go.sum` | The same. |
| Java, .NET | `pom.xml`, `gradle.lockfile`, `packages.lock.json` | The same. |
| Ruby, PHP, Elixir | `Gemfile.lock`, `composer.lock`, `mix.lock` | The same. |
| C and C++ | `conan.lock`, `vcpkg.json` | The same. |
| Swift, Dart, R, Julia, Haskell, OCaml | `Package.resolved`, `pubspec.lock`, `renv.lock`, `Manifest.toml`, `cabal.project.freeze`, an opam lock file | The same. |
| An SBOM | CycloneDX or SPDX JSON (`bom.json`, `*.cdx.json`, `*.spdx.json`) | Every component it lists. |
| A container build | `Dockerfile` | The packages its install lines pin. |
| A source file | Python, JavaScript, TypeScript, Rust, C, C++ | The packages it imports, and code copied from a library before that library's fix. Any other language is fingerprinted only. |
| A change | A unified diff, as `git diff` prints it | Only what the added lines introduce. |

Each package comes back as one of four verdicts: **affected** (the
advisory ids, the severity, the version that fixes it and the one upgrade
that clears them all), **unreachable** (every advisory names functions
your code does not call), **no known advisory**, or **error**. No known
advisory means no published advisory matched the pin, not that the
package is safe.

A hand-written manifest (`requirements.txt`, `pom.xml`, `vcpkg.json`)
names only your direct dependencies. A lockfile or an SBOM names every
package the resolve settled on, so it costs more searches and covers more.

**Dependencies.** A manifest, lockfile, SBOM or Dockerfile:

    ~/.skytale/bin/skytale search package-lock.json
    ~/.skytale/bin/skytale search requirements.txt
    ~/.skytale/bin/skytale search Cargo.lock
    ~/.skytale/bin/skytale search sbom.cdx.json
    ~/.skytale/bin/skytale search Dockerfile

A lockfile or SBOM is followed two levels past the packages it names.
`--depth` changes that: `0` searches only the lines of the file, a larger
number goes further, at one encrypted search per package found.

    ~/.skytale/bin/skytale search package-lock.json --depth 0
    ~/.skytale/bin/skytale search package-lock.json --depth 4

One package at one version, with no project around it. Standard input
has no name, so `--filename` says which format the line is:

    echo 'requests==2.25.0' | ~/.skytale/bin/skytale search - --filename requirements.txt

Every manifest in a repository, stopping at the first that needs review:

    git ls-files | grep -E '(package-lock\.json|Cargo\.lock|go\.sum|requirements\.txt)$' |
      while read -r f; do ~/.skytale/bin/skytale search "$f" || break; done

**Only what changed.** Give the manifest's previous version as `--base`
and only the pins this version adds are searched:

    git show main:package-lock.json > /tmp/base.json
    ~/.skytale/bin/skytale search package-lock.json --base /tmp/base.json

**Only what you call.** Name the functions your code calls and an
advisory about any other function comes back unreachable:

    ~/.skytale/bin/skytale search requirements.txt --symbols requests.get,PIL.Image.open
    ~/.skytale/bin/skytale search package-lock.json --symbols lodash.merge,axios.get

Each name is `package.symbol`.

**Source code.** One source file is searched for the packages it imports
and for code copied from a library before that library's fix:

    ~/.skytale/bin/skytale search app.py
    ~/.skytale/bin/skytale search app.py --dependencies requirements.txt   # imports at the versions the manifest pins
    ~/.skytale/bin/skytale search vendored.c --thorough                    # every fingerprint of the file, not a sample
    ~/.skytale/bin/skytale search tokens.txt --data-files                  # also check a data file for secrets

To search many files, hand over a list rather than starting the binary once
per file. Every start spends part of an hourly budget, and a sweep of one
start per file is refused once that is spent:

    git ls-files '*.py' '*.rs' | ~/.skytale/bin/skytale search --files-from -

Python, JavaScript, TypeScript, Rust, C and C++ have their imports read;
other languages are fingerprinted only. `--language` and `--filename`
name the language or the format when the contents do not, which is what
standard input needs:

    cat app.py | ~/.skytale/bin/skytale search - --filename app.py
    git show HEAD~3:src/server.ts | ~/.skytale/bin/skytale search - --filename server.ts   # a file as it was
    ~/.skytale/bin/skytale --code build/gen.inc --language c                               # an extension that says nothing

**A change.** A unified diff is searched for what its added lines
introduce, manifest files as dependencies and source files as code:

    git diff main | ~/.skytale/bin/skytale search -
    git diff --cached | ~/.skytale/bin/skytale search -      # before you commit
    git diff HEAD~1 | ~/.skytale/bin/skytale search -        # the last commit
    git diff main...HEAD | ~/.skytale/bin/skytale search -   # everything this branch adds
    git diff main -- '*.lock' | ~/.skytale/bin/skytale search -   # only its lockfile changes
    ~/.skytale/bin/skytale search fix.patch                  # a patch file someone sent you

`--dependencies`, `--code` and `--diff` name a file's kind outright when
you would rather not rely on the reading:

    ~/.skytale/bin/skytale --dependencies deps.txt --filename requirements.txt
    ~/.skytale/bin/skytale --code snippet.txt --language python
    ~/.skytale/bin/skytale --diff review.txt

**Reports and scripts.** `--json` prints a machine-readable report and
`--sarif` a SARIF log that code-scanning tools ingest; a diff's code
findings then go to standard error, so stdout stays one document.

    ~/.skytale/bin/skytale search package-lock.json --json > report.json
    ~/.skytale/bin/skytale search package-lock.json --sarif > report.sarif

The exit status is 0 when nothing is affected, 1 on a finding and 2 when
the search could not complete, so a script can tell them apart:

    ~/.skytale/bin/skytale search package-lock.json || echo "review needed"

**Getting a key from the command line.** Your email address is sent to Skytale,
which mails a 6-digit code to it; the code saves a key to `~/.skytale/config`.

    ~/.skytale/bin/skytale --signup you@example.com
    ~/.skytale/bin/skytale --signup-code 123456

**Checking the install.**

    ~/.skytale/bin/skytale --usage           # the plan, the credit used, when it resets
    ~/.skytale/bin/skytale --known-answers   # search pins with published advisories; exits 1 if one comes back wrong
    ~/.skytale/bin/skytale --compat          # does this release fit the service: exits 0 or 1
    ~/.skytale/bin/skytale --repair          # delete the cached index; it downloads again
    ~/.skytale/bin/skytale --refresh-keys    # make new keys here and upload the computation keys
    ~/.skytale/bin/skytale --help            # the rest

`--offline` sends no request at all.

## More examples

**Before you add a package.** One line in the ecosystem's own format,
with `--filename` to say which format it is:

    echo 'pillow==9.4.0' | ~/.skytale/bin/skytale search - --filename requirements.txt
    echo 'require golang.org/x/net v0.7.0' | ~/.skytale/bin/skytale search - --filename go.mod

**Before you commit.** As `.git/hooks/pre-commit`, this stops a commit
whose staged change adds a vulnerable package:

    #!/bin/sh
    git diff --cached | ~/.skytale/bin/skytale search -
    case $? in
      1) echo "a staged change adds a vulnerable package" >&2; exit 1 ;;
      2) echo "the search did not complete: not checked" >&2 ;;
    esac

**The news about what you run.** The recent cyber security news that
names any of them:

    ~/.skytale/bin/skytale search news nginx openssl tailscale

**Every morning.** Threat intelligence for your tech stack, from cron:
list what you run in `~/.skytale/stack.txt`, one name a line, and each
weekday at 08:00 the new stories are appended to a file. A run with
nothing new prints nothing. `examples/news/` has this line and a systemd
timer, a launchd agent and a Claude Code hook.

    0 8 * * 1-5 $HOME/.skytale/bin/skytale --digest --news $HOME/.skytale/stack.txt >> $HOME/cyber-news.txt 2>&1

**Someone else's pull request.** Before you check it out:

    gh pr diff 482 | ~/.skytale/bin/skytale search -
    git fetch origin pull/482/head && git diff main...FETCH_HEAD | ~/.skytale/bin/skytale search -

**Between two releases.** Only what the newer lockfile adds:

    git show v2.3.0:Cargo.lock > /tmp/old.lock
    ~/.skytale/bin/skytale search Cargo.lock --base /tmp/old.lock

**A project you have not cloned.** The lockfile alone is enough:

    curl -sL https://raw.githubusercontent.com/<org>/<repo>/main/go.sum |
      ~/.skytale/bin/skytale search - --filename go.sum

**A container image.** Have an SBOM tool list what the image holds, then
search the list:

    syft <image> -o cyclonedx-json > image.cdx.json
    ~/.skytale/bin/skytale search image.cdx.json
    ~/.skytale/bin/skytale search Dockerfile          # what the build file itself pins

**Every lockfile in a repository.** One JSON report beside each:

    git ls-files '*package-lock.json' '*Cargo.lock' '*go.sum' '*poetry.lock' |
      while read -r f; do ~/.skytale/bin/skytale search "$f" --json > "$f.report.json"; done

**A quick pass, then a deep one.** `--depth 0` searches only the packages
the file names; a larger number follows what they pull in:

    ~/.skytale/bin/skytale search sbom.cdx.json --depth 0
    ~/.skytale/bin/skytale search sbom.cdx.json --depth 4

**Reading the JSON report.** `summary` holds the counts and `pins` one
entry per package, each with a `status`:

    ~/.skytale/bin/skytale search package-lock.json --json > report.json
    jq '.summary' report.json
    jq -r '.pins[] | select(.status == "affected") | "\(.name) \(.version)"' report.json
    jq -r '.pins[] | select(.status == "affected") | .advisories[].id' report.json | sort -u
    jq -r '.pins[] | select(.status == "error") | "\(.name): \(.reason)"' report.json   # what was not checked
    jq -e '.summary.exploited == 0' report.json                                         # fail only on a known-exploited finding

**Code scanning.** A SARIF log for the pins a branch adds, ready for a
code-scanning upload:

    git diff main...HEAD | ~/.skytale/bin/skytale search - --sarif > results.sarif

**A Makefile target**, so `make search` fails the build on a finding:

    search:
    	~/.skytale/bin/skytale search package-lock.json

**A build that must not change under you.** `SKYTALE_NO_UPDATE=1` holds
the installed version in place for the run:

    SKYTALE_NO_UPDATE=1 ~/.skytale/bin/skytale search package-lock.json --json > report.json

## Every flag

What to search. `-` in place of a file reads standard input.

| Flag | What it does |
|---|---|
| `search <file>` | Search the file, reading its kind from its name and contents. |
| `--dependencies <file>` | The file is a manifest, lockfile, SBOM or Dockerfile. |
| `--code <file>` | The file is one source file. |
| `--diff <file>` | The file is a unified diff. |
| `--files-from <list>` | Search every file the list names, one path per line, in one run. Each report follows a `== <path>` line, as text. The exit status is 1 if any file has a finding, else 2 if any was not checked. |
| `search news <name>...` | Cyber security news about the names given: products, packages or CVE ids. A file called `news` is searched as `./news`. |
| `--news <file>` | Cyber security news about the names in the file, one a line: products, packages or CVE ids. |
| `--digest` | With `--news` or a manifest: only the news not shown before, one line a story. Nothing new prints nothing. |
| `--seen <file>` | With `--digest`: where the stories already shown are remembered. Kept with the index data when absent. |
| `--filename <name>` | The name the format or the language is read from, for standard input or a file whose own name says nothing. |
| `--language <lang>` | With `--code`: `python`, `javascript`, `rust`, `c` or `cpp`. Read from the file name when absent. |

How far to search.

| Flag | What it does |
|---|---|
| `--base <file>` | The manifest's previous version. Only the pins this version adds are searched. |
| `--depth <n>` | How far to follow past the packages the file names, from 0 to 8. Without it a lockfile or SBOM is followed two further. |
| `--symbols <list>` | Comma-separated `package.symbol` names your code calls. An advisory about any other function comes back unreachable. |
| `--thorough` | With `--code`: send every fingerprint of the file instead of a sample. |
| `--data-files` | With `--code`: also check a file that reads as data for secrets. |

The report.

| Flag | What it does |
|---|---|
| `--json` | The dependencies report as JSON. |
| `--sarif` | The dependencies report as a SARIF 2.1.0 log. |
| `--ci` | With `--diff` or `--dependencies`: a workflow comment per finding, then a summary. The [CI action](CI.md) runs this for you. |
| `--whole <file>` | With `--ci`: the same change as a diff that carries each manifest whole (`git diff -U<large>`), for the formats that cannot be read from a fragment. |
| `--fail-on <level>` | With `--ci`: the finding that exits 1. `any` (the default), `high`, `critical`, `exploited` or `never`. |
| `--scope <changed\|all>` | With `--ci`: the pins the change adds (the default), or every manifest in the repository. |
| `--summary-file <path>` | With `--ci`: append the Markdown summary to this file. |
| `--outputs-file <path>` | With `--ci`: append `affected=`, `exploited=` and `scan_findings=` lines to this file. |
| `--findings-file <path>` | With `--ci`: write the findings to this file as Markdown. The file is removed when there are none. |

The install.

| Flag | What it does |
|---|---|
| `--usage` | Print the plan, the share of credit used and when it resets. |
| `--signup <email>` | Send this address to Skytale, which mails a 6-digit code to it. Nothing else is sent. |
| `--signup-code <code>` | Finish `--signup`: the code redeems an API key, saved to `~/.skytale/config`. An address that already has an account gets one more key; its others keep working. |
| `--known-answers` | Search pins whose advisory is published. Exits 1 on a wrong answer, 2 when one could not be checked. |
| `--compat` | Print whether this release fits the service. Exits 0 or 1. |
| `--verify` | Verify the upload of the computation keys. |
| `--check-search [n]` | Time `n` round trips to the service, ten when no number is given. |
| `--refresh-keys` | Make new keys here and upload the computation keys. The secret key stays on this machine. |
| `--repair` | Delete the cached index. It downloads again on the next search. |
| `--verify-release <tarball>` | Check a downloaded release tarball against the `.mldsa` signature beside it and the post-quantum release key built into this binary. Exits 0 or 1. The self-updater runs this itself; no request is made. |
| `--setup` | Print this device's one-way fingerprint and exit. No request is made. |
| `--offline` | Send no request and do not update. |
| `--uninstall` | Remove this install and its entries in your agents' MCP settings. |
| `--version` | Print the version and the protocol, then exit. |
| `--help`, `-h` | Print this list and exit. |

A gate in a script, which fails only on a known-exploited finding:

    git diff origin/main...HEAD > /tmp/change.diff
    ~/.skytale/bin/skytale --diff /tmp/change.diff --ci --fail-on exploited --summary-file /tmp/summary.md
