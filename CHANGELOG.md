# Changelog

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
