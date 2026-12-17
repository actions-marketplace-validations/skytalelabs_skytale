# Recipes

Each file here is a prompt to paste to a coding agent that has the
`skytale` MCP server installed (`install.md` gets it there). Every
search the agent makes is encrypted on the machine; no package name,
file or diff leaves it in plaintext.

| Ask | Recipe |
|---|---|
| Install Skytale and wire it into this agent | `install.md` |
| Search this project before I open the PR | `project.md` |
| Search this lockfile | `lockfile.md` |
| Check this Dockerfile, or everything in the image it builds | `container.md` |
| Which of our services are exposed to one advisory | `blast-radius.md` |
| Add to GitHub Actions, Gitea Actions or Forgejo Actions: fail a pull request that adds a vulnerable dependency | `ci-gate.md` |
| Add to GitLab CI | `ci-gitlab.md` |
| Add to Bitbucket Pipelines | `ci-bitbucket.md` |
| Add to Azure Pipelines | `ci-azure.md` |
| Search the whole repository every night | `ci-nightly.md` |
| Upload findings to code scanning as SARIF | `ci-sarif.md` |
| Open upgrade PRs for everything vulnerable | `upgrade-prs.md` |
| Check what our dependencies depend on, three levels down | `depth.md` |
| Check this vendored file for known vulnerable code | `fingerprint.md` |
| Which of these findings can our code actually reach | `reachability.md` |
| What should I fix first | `triage.md` |
| Is anything in this lockfile known malware | `malware.md` |
| Which advisory snapshot did this search run against | `snapshot.md` |
| Which of these findings are being exploited in the wild | `exploitation.md` |
| Scan this diff for leaked secrets before I push | `secrets.md` |
| Set up threat intelligence for our tech stack, on a timer | `news.md` |
