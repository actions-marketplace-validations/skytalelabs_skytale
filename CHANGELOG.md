# Changelog

## 0.0.12

- New: `skytale search news nginx openssl` searches the cyber security news for the names you give, with no file to write first.

## 0.0.11

- Maintenance release

## 0.0.10

- New: `skytale search <file>` on the command line. It reads whether the file is a manifest, a source file or a diff.
- New: a Dockerfile or Containerfile is searched for the packages its apt, apk, zypper, pip and npm installs name, in the release its base image states.
- Fixed: a composer.lock package installed from a branch (`dev-master`, or the numbered alias `6.4.x-dev`) is searched at that branch instead of being skipped, so the advisories published against it are reported.
- Fixed: in a pom.xml, a dependency on another module of the same multi-module project is searched at the project's own version instead of being counted unchecked, so the advisories published against those modules are reported. Such a dependency states no version of its own: only the parent pom.xml writes it down, and the scanner reads no file but the one it is given.
- New: a pom.xml is searched for the artifact it builds as well as its dependencies, so a fork of a published release is reported against the advisories of that release. The coordinate is the project's own artifactId, with the group and version it inherits from its parent.
- Fixed: a Maven milestone or release-candidate number of two digits (11.0.0-M20) no longer reads as older than one of one digit.
- Fixed: the upgrade recommended for a Debian or Ubuntu package is the highest fix its advisories name. Versions are ordered as dpkg orders them, so `+deb12u15` is above `+deb12u9`.
- Fixed: Alpine package versions are ordered as apk orders them, so revision `-r10` is above `-r9`.
- Fixed: an advisory's `aliases` are whole ids, each listed once; the list no longer ends in a fragment of an id.
- Fixed: an advisory is reported once per package, where it could appear twice with two handles.
- New: shell, SQL, Dart, R, Haskell and Clojure files are checked for copied vulnerable code.
- Fixed: a search refused because the month's allowance is spent says so in its `--json` report's `notes` and in a `--sarif` log's notifications, where before only the plain-text report said it. A script or an agent reading the report can now tell the user when the allowance starts again and where to upgrade.
- New: a bespoke cyber news feed for your tech stack. Ask the `news` tool about the products and packages you run and get only the stories that matter to you.
- New: `skytale --news <file>` searches the news for the names in a file, one a line.
- New: `--digest` prints only the news not shown before, and nothing when there is nothing new.

## 0.0.9

- New: `skytale search <file>` on the command line. It reads whether the file is a manifest, a source file or a diff.
- New: a Dockerfile or Containerfile is searched for the packages its apt, apk, zypper, pip and npm installs name, in the release its base image states.
- Fixed: a composer.lock package installed from a branch (`dev-master`, or the numbered alias `6.4.x-dev`) is searched at that branch instead of being skipped, so the advisories published against it are reported.
- Fixed: in a pom.xml, a dependency on another module of the same multi-module project is searched at the project's own version instead of being counted unchecked, so the advisories published against those modules are reported. Such a dependency states no version of its own: only the parent pom.xml writes it down, and the scanner reads no file but the one it is given.
- New: a pom.xml is searched for the artifact it builds as well as its dependencies, so a fork of a published release is reported against the advisories of that release. The coordinate is the project's own artifactId, with the group and version it inherits from its parent.
- Fixed: a Maven milestone or release-candidate number of two digits (11.0.0-M20) no longer reads as older than one of one digit.
- Fixed: the upgrade recommended for a Debian or Ubuntu package is the highest fix its advisories name. Versions are ordered as dpkg orders them, so `+deb12u15` is above `+deb12u9`.
- Fixed: Alpine package versions are ordered as apk orders them, so revision `-r10` is above `-r9`.
- Fixed: an advisory's `aliases` are whole ids, each listed once; the list no longer ends in a fragment of an id.
- Fixed: an advisory is reported once per package, where it could appear twice with two handles.
- Fixed: a search refused because the month's allowance is spent says so in its `--json` report's `notes` and in a `--sarif` log's notifications, where before only the plain-text report said it. A script or an agent reading the report can now tell the user when the allowance starts again and where to upgrade.

## 0.0.8

- Maintenance release

## 0.0.7

- Maintenance release

## 0.0.6

- New: `skytale search <file>` on the command line. It reads whether the file is a manifest, a source file or a diff.
- New: a Dockerfile or Containerfile is searched for the packages its apt, apk, zypper, pip and npm installs name, in the release its base image states.
- Fixed: a composer.lock package installed from a branch (`dev-master`, or the numbered alias `6.4.x-dev`) is searched at that branch instead of being skipped, so the advisories published against it are reported.
- Fixed: in a pom.xml, a dependency on another module of the same multi-module project is searched at the project's own version instead of being counted unchecked, so the advisories published against those modules are reported. Such a dependency states no version of its own: only the parent pom.xml writes it down, and the scanner reads no file but the one it is given.
- New: a pom.xml is searched for the artifact it builds as well as its dependencies, so a fork of a published release is reported against the advisories of that release. The coordinate is the project's own artifactId, with the group and version it inherits from its parent.
- Fixed: a Maven milestone or release-candidate number of two digits (11.0.0-M20) no longer reads as older than one of one digit.
- Fixed: the upgrade recommended for a Debian or Ubuntu package is the highest fix its advisories name. Versions are ordered as dpkg orders them, so `+deb12u15` is above `+deb12u9`.
- Fixed: Alpine package versions are ordered as apk orders them, so revision `-r10` is above `-r9`.
- Fixed: an advisory's `aliases` are whole ids, each listed once; the list no longer ends in a fragment of an id.
- Fixed: an advisory is reported once per package, where it could appear twice with two handles.

## 0.0.5

- Maintenance release

## 0.0.4

- Maintenance release

## 0.0.3

- Maintenance release

## 0.0.2

- New: `skytale search <file>` on the command line. It reads whether the file is a manifest, a source file or a diff.
- New: a Dockerfile or Containerfile is searched for the packages its apt, apk, zypper, pip and npm installs name, in the release its base image states.
- Fixed: a composer.lock package installed from a branch (`dev-master`, or the numbered alias `6.4.x-dev`) is searched at that branch instead of being skipped, so the advisories published against it are reported.
- Fixed: in a pom.xml, a dependency on another module of the same multi-module project is searched at the project's own version instead of being counted unchecked, so the advisories published against those modules are reported. Such a dependency states no version of its own: only the parent pom.xml writes it down, and the scanner reads no file but the one it is given.
- Fixed: a Maven milestone or release-candidate number of two digits (11.0.0-M20) no longer reads as older than one of one digit.
- Fixed: the upgrade recommended for a Debian or Ubuntu package is the highest fix its advisories name. Versions are ordered as dpkg orders them, so `+deb12u15` is above `+deb12u9`.
- Fixed: Alpine package versions are ordered as apk orders them, so revision `-r10` is above `-r9`.
- Fixed: an advisory's `aliases` are whole ids, each listed once; the list no longer ends in a fragment of an id.
- Fixed: an advisory is reported once per package, where it could appear twice with two handles.

## 0.0.1

- First release.
