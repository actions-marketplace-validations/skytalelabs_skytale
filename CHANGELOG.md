# Changelog

## 0.0.27

- Changed: Maintenance and reliability fixes.

## 0.0.26

- Changed: Maintenance and reliability fixes.

## 0.0.25

- Changed: Maintenance and reliability fixes.

## 0.0.24

- Changed: the search, connect and info tools say they use fully homomorphic encryption.

## 0.0.23

- New: finds copied code for fixes that only added or changed a line.
- Changed: a failed setup download waits before it retries.

## 0.0.22

- Changed: the Claude Code plugin starts the scanner release it shipped with.

## 0.0.21

- Changed: the agent skill asks before it saves your stack file.

## 0.0.20

- New: add Skytale from Kiro.
- Changed: the agent skill installs the scanner from npm or PyPI.

## 0.0.19

- New: add Skytale from Claude Code plugins, Gemini CLI, Cursor or VS Code.
- Fixed: PyPI pre-release and development versions are now compared in the right order.

## 0.0.18

- Changed: Maintenance and reliability fixes.

## 0.0.17

- New: GitHub Action option to ignore findings with no fix yet.

## 0.0.16

- New: Sign up from the terminal with --signup, with no website visit.
- New: Agents can sign you up with the signup and signup_code tools.
- New: The installer asks for your email and mails a sign-up link.

## 0.0.15

- Fixed: a thorough search of a large file now sends every fingerprint.
- New: Install from npm, PyPI or Homebrew as well as crates.io.
- Changed: Faster searches on lockfiles with thousands of packages.
- Changed: Removed the feedback tool, so no plain text ever leaves your machine.
- Changed: The agent skill checks the installer's checksum before running it.
- Fixed: The installer no longer duplicates a skill ClawHub already installed.
- Fixed: The GitHub Action no longer warns that Node 20 is deprecated.

## 0.0.12

- New: `skytale search news nginx openssl` searches news for the names given

## 0.0.10

- New: search the security news relevant to your tech stack
- New: `--digest` shows only the news you have not seen
- New: copied vulnerable code found in shell, SQL, Dart, R, Haskell, Clojure

## 0.0.9

- Changed: `--json` and `--sarif` reports say when your monthly allowance is spent

## 0.0.6

- New: a pom.xml search also covers the artifact it builds
- Fixed: modules of a multi-module Maven project are searched
- Fixed: Maven versions like 11.0.0-M20 sort correctly
- Fixed: Debian, Ubuntu and Alpine versions sort as their package managers do

## 0.0.2

- New: `skytale search <file>` for manifests, source files and diffs
- New: Dockerfile and Containerfile searches cover the packages they install
- Fixed: composer.lock packages installed from a branch are searched
