# Skytale: security

Skytale installs to `~/.skytale` (or `$SKYTALE_HOME` if you set it).
Its `bin/` directory holds two programs and the source of one of them:

- the **host**, `skytale`: it holds your keys, reads your manifests, encrypts and decrypts, and is the only part that touches
  the network. All of its source is in `src/`, the same source this
  repository carries, and you compile it yourself with `build_auditable.sh`.
- the **closed component**, `lib/skytale-planner`: Skytale's dataset-specific logic.
  It ships compiled, not as source, and the host starts it inside a sandbox
  (source in `src/planner_ipc/`) that gives it no network, no way to open
  a file, no new processes and an empty environment, only a pipe back to
  the host.

The commands below run from this repository after `bash scripts/fetch_release.sh`,
or from that `bin/` directory.

## In short

- The package names and versions you search are encrypted on your machine
  before they leave it. The server only ever sees ciphertext and cannot
  decrypt it, so it holds no list of your dependencies to breach, sell or
  hand over. What it does see is how many searches a run makes and when
  (*The count and timing of searches* below).
- Every request Skytale makes, apart from downloading a signed
  update, is in one file you compile yourself, and that file refuses any
  body the local encryptor did not produce, except the email address and
  code of a sign-up you start, which go as plain text to two endpoints.
- The closed component runs in a sandbox you compile and test: no
  network, no files, no new processes.
- The encryption hides which packages you search; it does not make the
  answers true. `--known-answers` searches pins whose advisory is published
  and fails if one comes back wrong (*What the server can do to your
  answers* below).
- The build proves its own checks would catch a broken build, and it
  confirms that the binary you run is the source you read (on macOS, with
  the toolchain recorded beside the script).

Each claim below comes with the command that checks it.

## Protocols at a glance

Every cryptographic protocol Skytale uses, and whether it resists a quantum
computer. Symmetric ciphers and hashes are only weakened by one, not
broken, so at these sizes they count as resistant. The sections below give
the detail and the command that checks each.

| Layer | Protocol | Quantum resistant |
|---|---|---|
| Connection, key exchange | TLS 1.3 only, cipher suite `TLS_AES_256_GCM_SHA384`. ML-KEM-1024, else the hybrid X25519MLKEM768. A classical exchange is refused. | Yes |
| Connection, server certificate | ECDSA, issued by a public certificate authority | No: no public authority issues a post-quantum certificate yet |
| Search encryption | BFV fully homomorphic encryption, via OpenFHE (Ring Learning With Errors) | Yes |
| Release signature | RSA-4096 over SHA-384, and ML-DSA-87. The updater requires both. | Yes, through ML-DSA-87 |
| Snapshot ledger signature | RSA over SHA-384 | No |
| Secret key file | AES-256-GCM, key from PBKDF2-HMAC-SHA384 | Yes |
| Index file sent to your machine | AES-256-CTR, checked against a SHA-384 digest | Yes |
| Ciphertext seal, device fingerprint, computation-key name | HMAC-SHA384 and SHA-384 | Yes |

Every hash Skytale computes for these is SHA-384.

## The claim

The package names and versions you search are encrypted on your machine
before they leave it. The server only ever sees ciphertext and cannot
decrypt it.

## Why that holds: one way out

Every search passes through OpenFHE's `Encrypt()` before it reaches any
network function. OpenFHE is an open-source, peer-reviewed implementation
of fully homomorphic encryption.

```
package@version -> [ OpenFHE Encrypt() ] -> ciphertext -> network
```

1. **Encrypt() gates the query.** The closed component names a search as plain
   numbers; the host turns each into a ciphertext with `skytale_encrypt()`
   (`src/crypto/encryption.cpp`), which is `cc->Encrypt(publicKey, pt)`,
   one line of OpenFHE. Nothing reaches the network before that call, and
   the closed component never holds any of your keys.

2. **The closed code has no network access, and cannot get any.** It
   is the only part not shipped as source. You can check that three ways:

   - *It asks for none.* The closed component's whole interface is a pipe
     (`src/planner_ipc/planner_pipe.h` lists every message in both
     directions). A search it wants made is a list of numbers. It never
     names a URL, a header or a byte of the wire.
   - *It is confined.* `src/planner_ipc/planner_sandbox.c` starts it with
     an empty environment and every descriptor closed except the pipe (its
     standard input and output) and its standard error, which it shares
     with the host for local messages. On Linux a seccomp filter allows
     these system calls and no others:
     - `read`, `write`, `readv`, `writev`, `lseek`, `close`, on the
       descriptors it already holds;
     - `mmap`, `munmap`, `mremap`, `mprotect`, `brk`, `madvise`;
     - `futex`, `set_robust_list`, `set_tid_address`, `rseq`;
     - `rt_sigaction`, `rt_sigprocmask`, `rt_sigreturn`, `sigaltstack`,
       and `tgkill` aimed at its own process only;
     - `clock_gettime`, `clock_nanosleep`, `getrandom`, `sched_yield`;
     - `newfstatat` and `fstat` (a path's metadata: whether it exists,
       its size and times, never its contents), `uname`, `getpid`,
       `gettid`, `prlimit64`, `arch_prctl`;
     - `exit`, `exit_group`, and `execveat` once, on the descriptor that
       starts the closed component itself.

     (`rseq`, `arch_prctl` and `fstat` where the architecture has them.)
     Every other call fails with `EPERM`: opening a file, creating a
     socket, starting a process or signalling another all fail. On macOS a
     Seatbelt profile denies everything except executing the closed component,
     reading the closed component's file itself, the root directory's entry,
     `/usr/lib`, `/System`, `/private/var/db/dyld`, `/dev/urandom` and
     `/dev/random`, and reading system settings (`sysctl`): no network, no
     file writes, no user files, no new processes. On both, resource limits
     also cap file writes at zero bytes and new processes at zero.
   - *You prove the confinement yourself.* `build_auditable.sh` compiles
     the sandbox and a stand-in for the closed component (`src/planner_ipc/sandbox_probe.c`)
     that tries to open a TCP and a UDP socket, a local service socket,
     read a file (on macOS also through `/System/Volumes/Data`, the data
     volume's path under `/System`), write a file, fork, exec, signal its
     parent and read the environment. `src/planner_ipc/verify_sandbox.c`
     starts it the way the host starts the real closed component and fails the
     build unless every attempt is refused while the pipe still carries
     bytes. The build then sabotages a copy of the sandbox each way it
     could fail (on Linux: no seccomp filter, sockets allowed, file opens
     allowed, the environment passed through; on macOS: a profile that
     allows everything, no `sandbox-exec`, the environment passed through)
     and stops if the self-test passes any of them.

3. **Every transfer is in open source.** Every request Skytale makes
   leaves through `src/egress/http_egress.c`, except the updater's download
   of a new release, which runs `curl` outside the egress (see *The
   updater* below):

   ```bash
   grep -c curl_easy_perform src/egress/http_egress.c    # the one-shot transfers
   grep -c curl_multi_perform src/egress/http_egress.c   # the parallel transfers
   grep -rlE 'curl_easy_perform|curl_multi_perform' src
   # Expected: src/egress/http_egress.c, and nothing else
   ```

   The closed component reaches the wire only through the host, which builds every
   request itself from values it pins and hands it to the egress. The
   egress checks each one against `src/egress/egress_url_policy.h`,
   `egress_header_policy.c` and `egress_pins.c`, and `ciphertext_seal.c`
   admits only your own encryptor's output as a search body. Add a
   `printf` to your copy of `http_egress.c` and every request prints. The
   host sends three kinds of body: search ciphertext, your computation
   keys (never the secret key), and a sign-up. The sign-up is the one
   plaintext body. It is sent only by `--signup`, `--signup-code` or the
   `signup` and `signup_code` tools, only to `/request-link` and `/verify`,
   with no API key, and is capped at `EGRESS_SIGNUP_BODY_MAX`; it carries
   your email address, the code you were mailed and the token the server
   answered with, and nothing else. Nothing the host sends can carry a
   package name. Its other requests, for
   the index snapshot, the encrypted warmup, the reachability check, the
   usage readouts, the version check and the snapshot ledger's record, send
   no body.

4. **Build it yourself.**

   ```bash
   bash scripts/build_auditable.sh                  # about 30 seconds; the first Linux run also builds the toolchain image, about 10 minutes
   bash scripts/build_auditable.sh --build-openfhe  # OpenFHE rebuilt from pinned upstream source too, about 5 minutes
   ```

   The build compiles every file in `src/` that belongs to the host. It
   runs the egress self-test (`src/egress/verify_egress.c`), which also
   sabotages the egress each way the script lists and requires the
   self-test to notice each
   one, and the sandbox self-test above with its own sabotages, and
   refuses to link if any of them fails. You then run a host you
   compiled, which starts the closed component we shipped.

   The release binary is this same script's output on both platforms,
   built with a pinned toolchain, a fixed `SOURCE_DATE_EPOCH` and
   `-ffile-prefix-map`, so neither the clock nor your directory reaches
   the bytes. On Linux that toolchain is the image `builder.Dockerfile`
   describes, on the base image pinned in `BASE_IMAGE`. On macOS it is the
   clang and macOS SDK recorded in `MACOS_TOOLCHAIN` beside the script,
   which the script reads and compares against what your machine has, and
   it links for a fixed deployment target so the macOS version you run
   does not reach the bytes either. A Mac on another Xcode gets a
   `DIGEST DIFFER` that names both toolchains, so you know which one to
   install.

   The run ends in `DIGEST MATCH` when your build is byte for byte the
   binary you are running, compared with the digest in the release
   (`skytale.sha384`). On macOS that comparison is
   made with both binaries' code signatures removed, on copies: the
   release carries an ad-hoc signature from Apple's `codesign`, which no
   compile and link of yours produces, and nothing else about the two
   binaries may differ. The digest in the release still anchors it: the
   binary whose signature is stripped for the comparison is the one beside
   the script, and the script checks that it is the published one.

   That digest came inside the archive it describes, so the script also
   fetches the one published separately, at
   `https://skytalelabs.com/releases/skytale-linux-x86_64.binary.sha384`
   (`-darwin-arm64.binary.sha384` on a Mac), and prints `PUBLISHED MATCH`
   or `PUBLISHED DIFFER`. The published one names the latest release, so an
   older archive differs from it without anything being wrong, and the
   build does not fail on it. `SKYTALE_AUDIT_OFFLINE=1` skips that one
   request. The digest covers the host. The closed component is not rebuilt, so
   the release publishes its digest too, at
   `skytale-linux-x86_64.planner.sha384` beside the other, and the build
   compares `lib/skytale-planner` with it and prints `PLANNER MATCH` or
   `PLANNER DIFFER`.

5. **Watch it run.**

   ```bash
   strace -e trace=network -f ~/.skytale/bin/skytale \
       search requirements.txt 2>&1 | grep connect
   # Expected: connections to the Skytale server only, all from the host
   ```

   The closed component is a child of the host and `-f` follows it: it makes no
   network system call, because the sandbox would refuse it.

## What you are trusting

- **OpenFHE**: open source, peer reviewed, BSD-2-Clause. Statically linked;
  `otool -L` (macOS) or `ldd` (Linux) on the binary names no OpenFHE
  library.
- **OpenSSL**: it never touches a package name: that path goes through
  `Encrypt()` alone, and OpenFHE does not call libcrypto. The host uses
  libcrypto for AES-256-GCM and PBKDF2-HMAC-SHA384 on your secret-key file
  (below), random bytes for that file's salt and IV and for the seal key,
  HMAC-SHA384 for the ciphertext seal and the device fingerprint, and
  SHA-384 to check the warmup download and to hash your computation keys. It
  does not decrypt the warmup: it hands the file and its key to the closed component
  over the pipe. `build_auditable.sh` links the static libssl and
  libcrypto shipped in `deps/lib`, built from the OpenSSL source
  `deps.lock` pins and also used by libcurl's TLS, so `ldd` (Linux) and
  `otool -L` (macOS) list neither and none loads from your system at
  launch. That OpenSSL offers the post-quantum key exchange (ML-KEM-1024,
  then the hybrid X25519MLKEM768) in every TLS handshake, whatever your
  system ships, and Skytale refuses a connection that agreed anything else:
  TLS older than 1.3 or a classical exchange (`src/egress/http_egress.c`).
- **The closed component**: it receives every `search`, `get` and `expand`
  call in full and in plaintext: the manifest, source file or diff you
  pass, and its file name. A file named by `dependencies_file` or
  `code_file` is opened read-only by the host (`src/host/skytale_path_arg.c`) and passed on as its
  contents; the closed component is never given the path. Finding packages means
  reading them out of that text. You do not have to trust it with your
  keys, your other files or the network, because the sandbox you compiled
  takes those away and its self-test checks that. Its answer is what your
  AI agent reads back as the tool's result: the host checks that the
  answer is a well-formed reply to that call and leaves its content
  unchecked, so a closed component could write anything there that your agent
  might act on. What
  you do trust is the sandbox itself, the operating system feature it is
  built on, and that the closed component you run is the one we released (it is
  covered by the release signature).
- **The host** is the program the egress and the self-tests check. The
  egress refuses any URL, header or body it does not allow, which catches
  bugs. The closed component does not share a process with it, so it cannot read
  the egress's seal key or your secret key.
- **The updater**: it downloads a new release with `curl` outside the
  egress, checks its signature, runs the new binary once to check that it
  starts, and installs it (see below). Set `SKYTALE_NO_UPDATE=1`, or
  `auto_update=off` in `~/.skytale/config`, to turn it off, or
  `auto_update=notify` to be told of a newer release and have nothing
  installed.
- **The hardness assumption**: the encryption rests on Ring Learning With
  Errors, the basis of lattice cryptography and of the NIST post-quantum
  standards. It is widely trusted, not unconditionally proven.

## What the server sees

Never a package name or version: Skytale sends only ciphertext and
the request metadata below. It talks to one server,
`https://api.skytalelabs.com` (`SKYTALE_HOST_SERVER_URL` in
`src/host/skytale_host_main.c`), and no flag, config line or variable changes
it; only the updater's check and download, and the check of the index
snapshot's public record, go elsewhere, to
`https://skytalelabs.com/releases`. `--offline` sends no request at all:
the egress refuses each one before it is built. Every request comes from
your IP address. Every request but those to `/releases` carries
your API key (`Authorization`) and `X-Skytale-Index`, which names the index
asked: `skytale`, or `cyber_news` for a news search. The egress admits those
two names and no other, and holds each index's requests to its own snapshot
and its own record of the key upload. Searches and the computation-key upload also carry your
install ID (a random UUID minted at first run into a `uuid-` file under
`~/.skytale/data`, one for each API key the machine has used) and Skytale's
version (`X-Client-Version`); searches also carry a hash of your
computation keys (`X-Keys-Hash`). The warmup
download sends back the snapshot id the server gave it (`X-Snapshot-Id`)
and, when it resumes, a byte offset (`Range`). The complete list of
headers Skytale sets, and the endpoints each may ride, is
`src/egress/egress_header_policy.c`. libcurl adds the transport's own
`Host`, `User-Agent` (`skytale`), `Accept` and `Content-Length`. The server also sees how many
searches each run makes and when (*The count and timing of searches*
below).

A sign-up is the one request that carries plaintext: your email address,
sent without a key to `/request-link` when you run `--signup` or call the
`signup` tool. Skytale mails a 6-digit code to it and answers with a random
token, kept in `~/.skytale/signup` (readable by you only). `--signup-code`
or the `signup_code` tool sends the address, the token and the code to
`/verify`, saves the API key it gets back in `~/.skytale/config`, and
deletes `~/.skytale/signup`.

`skytale --setup` prints a one-way device fingerprint, which the
installer sends when it registers an install. It is an HMAC-SHA384 of `<machine-id>:<username>` under a
fixed key compiled into `src/host/device_id.c` (the ASCII string
`sky-dev-8f7a2c1e4b9d6053a7e1f284`), so the same machine and user always
give the same fingerprint. The machine ID is `/etc/machine-id` on Linux
and the platform UUID on macOS (`src/host/machine_id.c`); the username is
`$USER`, or `$LOGNAME` without it. Skytale never sends it:
`--setup` prints it and makes no request.

The installer does send it. When you have no API key yet, `install.sh`
runs `skytale --setup` and POSTs
`{"device_hash": "<that fingerprint>"}` to `/register` on
`https://api.skytalelabs.com`, and the reply is the API key it writes to
your config. It is sent so that re-running the installer on a machine
you already registered is recognised as the same install and mints no
second key, and that is what the server learns from it:
whether two registrations came from the same machine and user. The key
is published above, so the fingerprint is a hash anyone can recompute;
it is no secret. The server cannot read the machine ID or the username out
of it, but it can confirm a guess at both. The machine ID is a random
value the operating system minted and never sends in the clear, so a
guess has to start from it. Where it cannot be read (no
`/etc/machine-id`, as in a minimal container) the input collapses to
`:<username>` and the fingerprint is a hash of the username alone: a
dictionary of common usernames recovers it, and every such machine with
that username registers as one install. Nothing else about the machine
goes with it (no hostname, no package list, no directory names), and the
request is made once, only on the run that registers. A key registered
this way has no account and cannot search until you sign up with your
email, so the [documented install](INSTALL.md) brings a key and never
registers. To install without sending it, bring your own key in the environment:
`curl -sL https://skytalelabs.com/install.sh | SKYTALE_API_KEY=YOUR_API_KEY bash`
(the `--key YOUR_API_KEY` flag does the same, but a command line is
readable by every user on the machine and an environment is not), or
leave an `api_key=` line in `~/.skytale/config`. With a key already in
hand the installer skips registration, so `--setup` is never run and no
fingerprint is computed.

### The count and timing of searches

The count and timing of searches are visible: the server sees how many
ciphertexts arrive and when, as it would for any remote service. Four
things stand between that total and a count of your packages.

**A search is not a package.** One
ciphertext routinely carries searches for several unrelated packages, the
number it carries varies, and the order they are sent in does not follow
the lockfile. Which packages a ciphertext serves, and how many, is inside
the ciphertext.

**A run is not a project.** One run can search one manifest or many: a CI
job over every lockfile of a repository, an agent searching several
projects in a session. The server sees one stream of ciphertexts and
cannot see how many manifests went into it, so a total does not give the
size of any one of them.

**Matches cost further searches.** A package with advisories takes more
searches than one without. A total therefore moves with findings as well as with size, and
the server cannot separate the two: the same total fits a large project
with few advisories and a small one with many.

**A search is not always a dependency.** A code scan sends the same kind
of encrypted search, in the same ciphertexts and on the same
route. The server cannot tell a dependency search from a code scan, or how
a total splits between them.

The total bounds the work one run did, and nothing finer. The server
cannot tell one large project with no advisories from a small one with
many, either from several projects searched together, or any of those from
a scan of source code.

The closed component chooses the count and timing, within caps the host sets
(`PLANNER_CALL_SEARCH_CAP` in `src/planner_ipc/planner_call.h`, 12288 searches
per call, a search sent again after a refusal included,
`PLANNER_CALL_REKEY_CAP` beside it for uploads of your computation keys,
and `PLANNER_SEARCHES_IN_FLIGHT` in `src/planner_ipc/planner_pipe.h`,
32 in flight at once), so a closed component built to misbehave could vary them to signal
the server; it cannot put a package name in a search, because it never
encrypts anything and the server cannot read a ciphertext, and it has no
other route out. On Linux the sandbox also lets it read file metadata
(whether a path exists, its size and times, never its contents), so what
it could signal is not only what you pass it. Against this you are
trusting that the closed component is the one we released.

## What the server can do to your answers

Everything above is about what the server learns, and says nothing about
whether what comes back is true. Homomorphic encryption gives
confidentiality; it gives no integrity.

- The server **cannot** learn which packages you searched, and cannot
  decrypt a search to find one package and answer that one differently.
  It sees ciphertext, the count of searches and when they arrived.
- The server **can** answer wrongly. An index built from stale advisory
  data, a build that dropped records, or a server that replied "No
  results." to every search would report your project clean. The report
  does say which of those clean verdicts rest on nothing (below), but a
  reply that carries plausible records for some packages and withholds
  the advisory for one is not something the search can see.

What Skytale already checks, on every search:

- A pin whose search fails, or whose answer cannot be read in full,
  is reported as an **error**, never as `no known advisory`, and the
  search exits 2 rather than 0.
- Exit 1 means findings and nothing else. A search that could not be
  completed at all (the server down, the allowance spent, the closed component
  gone, or `--offline`, which fetches no index and has no local database
  to fall back on) exits 2, so a CI job gating on 1 cannot read a
  broken run as a clean or an affected one.
- An answer that says part of the index could not be reached makes its pin
  an error for the same reason, and a refusal because the account's
  credit is used is reported as that, naming the pins it left unchecked.
- A pin answered in full that no advisory covers is reported as
  `no known advisory` (`"status": "no_known_advisory"` in the JSON), never
  as clean or safe. An empty index, a misspelled name and a private
  package all read that way, which is what the known-answer check below
  is for.
- The encrypted index file is checked against the SHA-384 the `/snapshot`
  reply gives for it. That hash comes from the same server, so it catches
  a damaged download, not a server that means to mislead.
- `--compat` prints the client/server verdict and when this install's copy
  of the index last updated.

What none of that checks: nothing in the protocol shows that the advisory
data is what OSV published, or that it is current. The answers carry no
signature.

What is signed is the snapshot ledger. Once a session Skytale fetches
the published record for the index snapshot the server named, from
`skytalelabs.com/releases/skytale-snapshots`, and verifies it with a
second compiled-in key (`src/host/snapshot_pubkey.h`,
`src/host/snapshot_ledger.c`). `info` says whether the snapshot has a
signed record. A snapshot without one is reported as unpublished and does
not block a search, so the ledger ties an answer to a published dataset
only when you read that line.

### Known-answer spot checks

```bash
skytale --known-answers
```

It searches a fixed set of pins whose advisory is published and settled
(`org.apache.logging.log4j:log4j-core` 2.14.1 (Log4Shell), `requests`
2.19.0, `flask` 0.12 and `lodash` 4.17.15) the way a real search does. Each
must come back affected AND carry its published advisory id. One that
does not fails the command:

```
known answers: 3 of 4 correct, 4 searches
ok    PyPI requests==2.19.0  affected, GHSA-x84v-xcm2-53pg
ok    PyPI flask==0.12  affected, GHSA-562c-5r94-xh97
WRONG npm lodash==4.17.15  expected affected GHSA-35jh-r3h4-6jhm; got clean
ok    Maven org.apache.logging.log4j:log4j-core==2.14.1  affected, GHSA-jfh8-c2jp-5v3q
The server did not return the published advisory for a pin it is known to
cover: its answers to this install are wrong or stale.
```

Exit 0 means every known answer came back, exit 1 that one came back and
was not the known one. Exit 2 means the check could not run: the usage
allowance is spent, or the server failed the searches. Those pins are
marked `ERROR`, never `WRONG`, and the last line gives the server's
reason and its next step:

```
known answers: 0 of 4 correct, 4 not checked, 1 searches
ERROR PyPI requests==2.19.0  not checked: usage limit reached; pin not searched
ERROR PyPI flask==0.12  not checked: usage limit reached; pin not searched
ERROR npm lodash==4.17.15  not checked: usage limit reached; pin not searched
ERROR Maven org.apache.logging.log4j:log4j-core==2.14.1  not checked: usage limit reached; pin not searched
Could not check: <the server's reason: which credit is used, and the link to continue>
The pins marked ERROR were never answered, so this run says nothing about whether the server's answers are right.
```

Run it beside your search in CI and gate on exit 1: a stale or broken
index fails the build instead of passing as a clean project. A spent
allowance (exit 2) is a billing condition. The expectations are
"affected" only: a published advisory is not withdrawn, while a pin
expected clean would turn affected the day a new advisory covers it.

What it does not do:

- It checks the server and the index, and leaves Skytale's own closed
  half unchecked: the check runs inside the closed component, so what holds the
  closed component to the code we released is still the release signature and the
  sandbox.
- The pins are fixed and the command sends only them, so its run of
  requests is a pattern the server can learn to recognise. It cannot
  read the searches, but it can see that this run is no ordinary one.
  Mixing the known pins into an ordinary run, where they are
  indistinguishable from the rest, would be the stronger form of this
  check, and Skytale does not do it.

## Data retention

This section is our policy for the server; the code in this repository
cannot show it. Searches and their answers are not stored, so the server
holds no inventory of your dependencies to lose or hand over. Your
computation keys are kept so a later session can reuse them. The request
metadata above is kept, never search content. What the code does show
holds whatever the policy: a search reaches the server as ciphertext it
cannot decrypt.

## Encryption parameters

The parameters are set in `src/crypto/encryption.cpp`
(`generate_private_context`).

| Parameter | Value |
|---|---|
| Scheme | BFV, via OpenFHE |
| Ring dimension N | 8192 |
| Plaintext modulus t | 65537 |
| Ciphertext modulus q | three 30-bit primes, log2 q = 90 |
| Key switching | HYBRID, three single-prime digits, one 30-bit auxiliary prime |
| Switching-key modulus | log2 = 120 |
| Secret key | uniform ternary, coefficients in {-1, 0, 1} |
| Error | discrete Gaussian, standard deviation 3.19 |
| Enforcement | `HEStd_128_classic` |

Two moduli matter. Searches are encrypted under q (90 bits), but the
computation keys you upload (rotation and relinearisation keys) are sent to
the server and live under the larger 120-bit modulus, so security is
computed at 120 bits.

Every known attack on Ring-LWE reduces to lattice reduction. Priced in the
Core-SVP model the Homomorphic Encryption Standard uses, the cheaper of the
two standard attacks (primal uSVP, block size 764) costs about 2^240
operations classically and 2^219 on a quantum computer. The 2018
Homomorphic Encryption Security Standard allows up to log2 q = 218 at
N = 8192 for 128-bit security; 120 is far inside that.

`HEStd_128_classic` makes OpenFHE refuse to generate keys if the ring or
modulus ever falls outside the standard's 128-bit table, so a build
at insecure parameters does not run.

The estimate does not cover implementation faults (bad randomness, key
reuse, decryption-failure oracles); the key custody below and the checks
above do.

## Self-update: what Skytale will install

The client updates itself. On startup, and every six hours while it runs,
it compares the version it has against the published one and installs a
newer signed release in the background.

An update replaces the `skytale` binary, the closed component in `lib/`,
`VERSION` and the agent skill in `skills/`. Where `~/.claude/skills` or
`~/.codex/skills` already holds that skill, its `SKILL.md` is refreshed
too. It does not touch `src/`, `build_auditable.sh` or anything else in
this tree. To move this tree to a newer release,
run `bash scripts/fetch_release.sh` yourself: it checks the release signature and
then checks the source inside the release against `src/` here, byte for
byte.

Because an update changes the binary and `lib/` underneath them, a build
you made with `build_auditable.sh` stops matching the installed binary
once one lands. To hold one audited version in place, turn auto-update
off:

    export SKYTALE_NO_UPDATE=1

Any value works, and the setting is permanent if you add
`auto_update=off` to `~/.skytale/config` instead. `auto_update=notify`
keeps the check and installs nothing: Skytale tells you a newer release
is out and leaves the one you verified in place until you install it.

Each release is published with a `.sig384`, an RSA signature over the
tarball's SHA-384. The release key is compiled into Skytale
(`src/update/release_pubkey.h`) and never fetched. The updater verifies the
signature with your own `openssl` before unpacking anything, and installs nothing on a machine
without `openssl`. A compromised download host, CDN, or TLS/DNS chain
cannot get a binary onto your machine without the signing key.

The same key is `ci/release.pub` in this repository. Take it from there:
the binary also holds the snapshot ledger's key, so a key pulled out of
it with `strings` may be the wrong one.

```bash
curl -sO https://skytalelabs.com/releases/skytale-darwin-arm64.tar.gz
curl -sO https://skytalelabs.com/releases/skytale-darwin-arm64.tar.gz.sig384
openssl dgst -sha384 -verify ci/release.pub \
    -signature skytale-darwin-arm64.tar.gz.sig384 \
    skytale-darwin-arm64.tar.gz
# Expected: Verified OK
```

`fetch_release.sh` runs the same check against the key in this repository.

Every release carries a second signature as well, a `.mldsa` made with
ML-DSA-87: the post-quantum signature scheme NIST standardised in FIPS 204,
which CNSA 2.0 requires for software signing. A signature is the one thing a
quantum computer would forge rather than read, so the release is signed both
ways and the updater installs nothing that is missing either. This second
key is compiled in beside the first
(`src/update/release_mldsa_pubkey.h`). The command above verifies the RSA
signature because `openssl` on macOS is LibreSSL, which cannot read an
ML-DSA key; Skytale checks the `.mldsa` itself, with the OpenSSL 3.5 built
into it, and you can run that check yourself:

```bash
skytale --verify-release skytale-darwin-arm64.tar.gz
# Expected: exit 0, with skytale-darwin-arm64.tar.gz.mldsa beside the tarball
```

Before installing, the updater runs the new binary once, to check that it
starts (`SKYTALE_UPDATE_SMOKE` in `src/update/update_script.h`). That run
is a full startup in a throwaway home (`data/update_smoke_home`, removed
afterwards), so it reads no config, keys or cache of yours and writes none.
It runs with `--offline`, so it sends no request and its own updater stays
off, and with `SKYTALE_API_KEY` set empty; otherwise it inherits the
updater's environment. It runs only after the signature and the version
check have passed.

## Your secret key on disk

The secret key that decrypts your searches lives in
`~/.skytale/data/private_ctx.bin`, which Skytale
writes encrypted with AES-256-GCM under a key derived (PBKDF2-HMAC-SHA384,
100,000 iterations, random 16-byte salt) from the machine's own identifier
mixed with a 32-byte secret kept in your operating system's keystore (the
macOS Keychain, or the Linux Secret Service). It never leaves the machine and
is never sent anywhere. `src/crypto/device_key.h` and
`src/crypto/keystore_secret.h` are the implementation.

- **The file leaves the machine** (a backup, a synced folder, a stolen
  disk image): defended. The copy does not decrypt anywhere else.
- **Someone reads the file on this machine**: defended where a keystore is
  available. The machine identifier is world-readable and the salt is in the
  file, but the keystore secret is not on the filesystem, so reading the file
  is not enough to derive its key.
- **No keystore available** (a headless box, CI, a container): Skytale
  falls back to deriving from the machine identifier alone and records that
  in the file. In that mode reading the file *is* enough, and the file's
  `0600` mode is the only control against a local reader.
- **The CI action's cached home**: a hosted runner is a new machine every
  job, so the action (`ci/search.mjs`) writes `data/device_id` beside the
  key file, an HMAC of your API key, and Skytale derives from that
  instead of the machine identifier. The id file is deleted again before
  the home is cached (`action.yml`) and written afresh on the next run, so
  the value the wrapping key is derived from is never stored next to the
  file it unwraps. The cached home then opens only with the secret the
  workflow already holds; a copy of the cache alone does not decrypt the
  key.

When the file cannot be read, Skytale replaces it only where the bytes
are provably its own to replace. It deletes the file and generates fresh
keys in three cases: the keystore
answers but no longer holds the secret this file was wrapped with, the
file decrypts but holds a key this build of OpenFHE cannot parse, and the
file is in the format of releases that derived its key with SHA-256, which
this release replaces instead of reading. Every
other failure leaves the file where it is and reports it as unreadable:
a file from another machine, one whose authentication tag does not match (a
flipped byte, a truncated copy), one carrying any other version Skytale
does not recognise, and a keystore that does not answer at all (a locked
Keychain, a session with no D-Bus). So a temporary condition never
destroys your keys, and a tampered file is never quietly replaced with
what would look to you like a fresh install.

Skytale writes this file only in the encrypted format, and it refuses
to read any other. A plaintext file holding the secret key unencrypted is
reported as unreadable and left untouched: loading it would defeat the
at-rest encryption, and deleting it would destroy keys Skytale cannot
prove are replaceable. Remove it yourself and the next start generates
fresh, encrypted keys. A file
wrapped from the machine identifier alone, written when no keystore was
available, is re-wrapped with the keystore secret the first time it loads
where the keystore answers; that rewrite is best effort, so if it cannot
be written the keys are still loaded and a later load tries again.
