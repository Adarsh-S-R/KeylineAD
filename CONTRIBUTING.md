# Contributing to KeylineAD

Thanks for helping improve KeylineAD. This guide covers setup, conventions, and what a good pull request looks like.

## Ground rules

- **Authorized use only.** Test against labs you own (for example GOAD or a local AD VM). Never run KeylineAD against, or commit data from, a real organization's domain.
- **No real secrets or data.** Test fixtures, screenshots, and issue reports must use fake domains (`corp.test`, `corp.local`), fake SIDs, and fake credentials. Scrub hostnames, usernames, hashes, and tickets before sharing anything.
- **Security issues:** report vulnerabilities in KeylineAD privately to the maintainer (use GitHub's private vulnerability reporting on the repository) instead of opening a public issue.

## Development setup

Requirements: Go (version in `go.mod`). No CGo is needed; SQLite is pure Go.

```bash
git clone https://github.com/Adarsh-S-R/KeylineAD.git
cd KeylineAD
go build -o kad ./cmd/kad
go vet ./...
go test ./...
```

Try the UI against a local database: `./kad ui --db keylinead.db --listen 127.0.0.1:8080`.

## Project layout

See the layout section in [README.md](README.md). In short: collectors live in `internal/collector`, rules in `internal/checks`, rule metadata in `internal/config`, the attack graph in `internal/graph`, and the embedded UI in `internal/ui/assets`.

## Adding or changing a check

1. Add catalog metadata (ID, name, category, severity, weight, star) in `internal/config`. Use the next free ID for the area, in the form `kad-<area>-<nnn>` (`auth`, `dir`, `cfg`, `pam`), or `kad-adcs-esc<N>` for ADCS escalation rules. IDs are permanent: never reuse or renumber one.
2. Implement the check in `internal/checks` and register it in that file's `init()` via `Registry[<test id>]`.
3. Return `NotEvaluable` with a specific reason when the data needed was not collected. Never guess "Secure" or "Vulnerable" from missing data.
4. Add unit tests with a small `model.ScanData` fixture covering vulnerable, secure, and not-evaluable cases.
5. If a rule stays unimplemented, record why in `internal/config/pending.go`.
6. Add remediation guidance in `internal/checks/guidance.go` where applicable.

## Code style

- Run `gofmt` on the files you change.
- `go vet ./...` and `go test ./...` must pass.
- Keep collectors defensive: bound sizes, never trust paths or names from a remote host, and treat everything read from a domain as untrusted input.
- UI is plain HTML, CSS, and ES modules with no build step. Use the design tokens in `css/tokens.css`, and check both dark and light themes and narrow widths.

## Commits and pull requests

- Use Conventional Commit subjects like the existing history: `feat(collector): ...`, `fix(checks): ...`, `docs: ...`, `chore: ...`. One logical change per commit.
- Keep PRs focused, describe what changed and why, and say how you tested it (unit tests, lab domain, screenshots for UI changes).
- Do not commit binaries, `*.db` files, scan output, or the local `demo-video/` project.

## License

By contributing, you agree that your contributions are licensed under the [Apache License 2.0](LICENSE).
