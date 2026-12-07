Scan this diff for leaked secrets before I push, with the skytale MCP server.

1. Take the change that is about to leave this machine: git diff --cached for what is staged, or git diff origin/main...HEAD for every commit the branch adds. Pass it to search as diff.

2. Token-like strings in the added lines are checked against the published formats of API keys, tokens and private keys. The string itself never leaves the machine; a secret row names the format and the line without quoting it. The same call also reports the dangerous calls and vulnerable imports the diff adds, so read the whole answer.

3. A secret that was committed and then deleted does not appear in the branch's net diff. Run git show --format= for each unpushed commit and pass each as diff, so the history that is about to be pushed is covered, not just its end state.

4. A file that reads as data (dozens of token-like strings, such as a file of hashes) is skipped and the first line of the answer says so; pass data_files true to check it, at the cost of more encrypted searches.

5. A format match is a candidate, not proof the token is live. For each row: name the line, say what format it matched, and ask me whether it is real. If it is, it is already compromised once committed: rotate it, then rewrite the commit before pushing.

6. For one file rather than a diff, pass code_file with its absolute path.
