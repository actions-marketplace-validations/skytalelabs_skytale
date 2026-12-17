# Threat intelligence for your tech stack, on a timer

Set this up once and the news comes to you: only the stories about what
you run, only the ones you have not seen. Your stack is encrypted on your
machine before it is searched, so nobody learns what is in it.

## 1. Write down your stack

Copy `stack.txt` to `~/.skytale/stack.txt` and replace the names with
yours: the products and services you run, your languages and runtimes,
and the packages you could not ship without. One name a line, the way a
headline would write it. A line that starts with `#` is a note.

An agent can fill it for you. Paste it `recipes/news.md`: it reads your
lockfiles, Dockerfiles, compose files and infrastructure code and writes
the file.

## 2. Try it

Ask about a few names first:

    ~/.skytale/bin/skytale search news nginx openssl

Then the digest of the whole stack:

    ~/.skytale/bin/skytale --digest --news ~/.skytale/stack.txt

The first run prints every story of the last 30 days that names your
stack, one line each. Run it again and it prints nothing: a digest shows
a story once. Add `--dependencies <lockfile>` to follow everything a
project pins as well.

## 3. Put it on a timer

| You have | Use | How |
|---|---|---|
| Linux or macOS with cron | `cron.txt` | `crontab -e` and paste the line. |
| Linux with systemd | `skytale-news.service`, `skytale-news.timer` | Copy both to `~/.config/systemd/user/`, then `systemctl --user enable --now skytale-news.timer`. |
| macOS | `com.skytalelabs.news.plist` | Copy to `~/Library/LaunchAgents/`, then `launchctl load ~/Library/LaunchAgents/com.skytalelabs.news.plist`. |
| Claude Code | `claude-code-hook.json` | Merge into `~/.claude/settings.json`: every session opens with the stories that are new. |

The timers append to `~/cyber-news.txt`. Change the last part of the
command to send the digest wherever you read: mail, a chat webhook, a
ticket. A run with nothing new prints nothing, so it never sends an empty
message.

A stack file holds up to 64 names. Each run searches every name, which
counts against your credit like any other search.
