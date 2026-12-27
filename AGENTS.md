# AGENTS.md

## Pull requests

### Title

- Use the Conventional Commits format, like the commit history: `type: summary`
  - types: `feat`, `fix`, `docs`, `test`, `refactor`, `chore`, `ci`
  - optional scope: `fix(ci): ...`, `chore(deps): ...`
- Lowercase, imperative, no trailing period, at most ~70 characters
- Describe the change, not the issue: `fix: label post-quantum stanzas with WrapWithLabels`
- For a PR with one commit, use that commit's subject as the title

### Description

- First line: the issues it closes, e.g. `Fixes #55.` (one `Fixes #N` per issue)
- Then only short bullet points, one line each, saying what changed
  - no prose paragraphs, no background essays, no headings
  - mention tests in one bullet (`Unit tests for ...`, `e2e: ...`)
- Leave out anything that is only true for a moment, like the CI state on main
  or other open PRs. Use a comment for that instead
- Keep the description current: when commits are added, update the bullets

Example:

```
Fixes #55.

- Label version 3 recipients and PQ identities `postquantum` (`WrapWithLabels`)
- Label symmetric version 1 recipients and identities `postquantum` (ChaCha20-Poly1305, like scrypt)
- Unit tests for the labels
- e2e: `--no-pq` expects the pq warning, PQ and symmetric encryption must not show it
```

## Commits

- Conventional Commits subject, same rules as the PR title
- Add `(#N)` to the subject when the commit fixes an issue: `fix: clear secrets on every exit (#52)`
- Body: wrapped at 72 columns, explains why, not how
- One logical change per commit, so a PR can be reviewed commit by commit
