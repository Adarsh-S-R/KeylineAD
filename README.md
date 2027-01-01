<p align="center">
  <img src="logo/logo-compact-dark-transparent.png" alt="KeylineAD" width="300" />
</p>

# KeylineAD

<p align="center">
  <strong>Active Directory Security Posture Auditor &amp; Attack Graph Workbench</strong>
</p>

<p align="center">
  Single-binary Go CLI (<code>kad</code>), local SQLite store, Tier-0 attack graph, Cypher explorer, and offline HTML & PDF reports.
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#capabilities">Capabilities</a> ·
  <a href="#cli-commands">CLI</a> ·
  <a href="docs/reference.md">Reference</a> ·
  <a href="#limitations">Limitations</a> ·
  <a href="#responsible-use">Responsible use</a>
</p>

---

## Overview

**KeylineAD (`kad`)** audits Active Directory configuration and finds privilege escalation paths to Tier-0. It reads LDAP, SYSVOL, ADCS and raw security descriptors, saves results in a local SQLite database, and shows them in an embedded web UI. There is no Neo4j, external service or login to set up.

- **Single binary:** the web UI, fonts and assets are embedded in `kad`.
- **Works on jumpboxes and air-gapped hosts:** run it headless and forward the UI port over SSH.
- **Live or offline:** scan a domain, or audit SharpHound, AD Explorer and event log captures.
- **Attack graph:** trace paths to Tier-0, rank choke points, run Cypher, and copy abuse commands per edge.
- **Fix preview:** see how a fix changes the score and Tier-0 paths before touching production.
- **History and overrides:** compare scans, adjust outcomes and severities, and add custom findings.
- **Reports:** a PDF that explains every finding, a self-contained HTML report with every check, your own branding (`--company`, `--client`, `--logo`), and BloodHound CE export or direct upload.

---

## Screenshots

| Posture dashboard | Attack graph |
| :---: | :---: |
| ![Overview](docs/screenshots/overview-dark.webp) | ![Attack graph](docs/screenshots/attack-graph-dark.webp) |

<details>
<summary><b>More screenshots (findings, inventory, report, light theme)</b></summary>

| Findings | Inventory |
| :---: | :---: |
| ![Findings](docs/screenshots/findings-dark.webp) | ![Inventory](docs/screenshots/inventory-dark.webp) |
| ![Findings, light theme](docs/screenshots/findings-light.webp) | ![Inventory, light theme](docs/screenshots/inventory-light.webp) |

| Dashboard, light theme | Attack graph, light theme |
| :---: | :---: |
| ![Overview, light theme](docs/screenshots/overview-light.webp) | ![Attack graph, light theme](docs/screenshots/attack-graph-light.webp) |

![PDF report: cover, summary and findings](docs/screenshots/report.webp)

![HTML report](docs/screenshots/report-html.webp)

</details>

---

## Quick Start

### 1. Install

Download the archive for your system from [Releases](https://github.com/Adarsh-S-R/KeylineAD/releases) and unpack it. There is nothing else to install: it is one file, `kad` (`kad.exe` on Windows).

| System | File |
|---|---|
| Linux | `linux_amd64.tar.gz`, or `linux_arm64.tar.gz` for ARM |
| macOS | `darwin_arm64.tar.gz` for Apple silicon, `darwin_amd64.tar.gz` for Intel |
| Windows | `windows_amd64.zip` |

On macOS, a file downloaded with a browser is blocked at first. Allow it with `xattr -d com.apple.quarantine kad`.

With Go installed, these work the same on every system:

```bash
# Puts kad in Go's bin folder
go install github.com/Adarsh-S-R/KeylineAD/cmd/kad@latest

# Or build it from source
git clone https://github.com/Adarsh-S-R/KeylineAD.git
cd KeylineAD
go build ./cmd/kad
```

Go 1.21 or newer works: with the default setting `GOTOOLCHAIN=auto`, the `go` command downloads the Go version this project's `go.mod` asks for by itself. Some repackaged Go builds, such as a Linux distribution's package, may set `GOTOOLCHAIN=local` in `$GOROOT/go.env`, and then only the installed version is used and an older one fails to build kad. Check with `go env GOTOOLCHAIN`; if it says `local`, run the command as `GOTOOLCHAIN=auto go install ...` or install Go from go.dev. `kad` lands in `$(go env GOPATH)/bin`, so add that folder to your `PATH` if the command is not found.

### 2. Scan a domain

The commands below are written for Linux and macOS. In Windows PowerShell, end a continued line with a backtick instead of `\`, and set the database with `$env:KAD_DB = "$HOME\keylinead.db"`.

```bash
# Standard scan: LDAP + SYSVOL, saved to SQLite with an HTML report
kad scan -d corp.local -s 10.10.10.10 -u svc_audit -p 'Password!' \
  --db keylinead.db -o corp_report.html

# Keep every scan in one place instead of the current folder
export KAD_DB="$HOME/keylinead.db"

# Deepest scan: DC probes, full DACLs and a host sweep
kad scan -d corp.local -s 10.10.10.10 -u svc_audit -p 'Password!' \
  --profile full --all-acls --sweep-hosts --db keylinead.db

# Pass-the-Hash or Kerberos ccache
kad scan -d corp.local -s 10.10.10.10 -u admin --nthash <nt_hash> --profile full -f bloodhound -o bh_export.zip
kad scan -d corp.local -s dc01.corp.local --ccache /tmp/krb5cc_1000 --profile passive

# Client certificate (PFX, or --cert/--key in PEM form)
kad scan -d corp.local -s dc01.corp.local --pfx svc_audit.pfx --pfx-pass '<pass>'
```

Messages and the result summary go to standard error, in color only on a terminal. `--log scan.log` keeps a plain copy (piping to `tee` turns color off), `NO_COLOR=1` turns color off and `--no-banner` hides the logo.

> `--sysvol <path>` uses a local or mounted copy of `SYSVOL\<domain>` instead of the SMB fetch (required for `--ccache` and certificate scans). Only one of `-p`, `--nthash`, `--ccache` and `--pfx`/`--cert` may be used.

### 3. Analyze offline data

```bash
# Evaluate an offline ScanData JSON snapshot and store in SQLite
kad analyze scandata.json --db keylinead.db -f html -o report.html

# Import SharpHound / BloodHound CE archive for Cypher and path analysis
kad import sharphound.zip --db keylinead.db
# A JSON file that is cut off stops the import; --allow-partial keeps what parsed and says so
kad import sharphound.zip --db keylinead.db --allow-partial

# Audit a Sysinternals AD Explorer snapshot (.dat) with no network access;
# add --sysvol with a copy of SYSVOL\<domain> for GPO file checks
kad snapshot corp.dat --db keylinead.db -o snapshot_report.html --save-scandata corp.json

# Add exported DC event logs (Security, System, Directory Service, NTLM/Operational)
# to any scan, analysis or snapshot
kad analyze corp.json --evtx ./dc-logs/ --db keylinead.db
```

### 4. Preview fixes

```bash
# Score and Tier-0 path impact of fixing one finding plus the 3 highest-impact choke points
kad scans simulate KL-1234567890 --db keylinead.db --fix <testId> --choke-points 3
```

### 5. Open the web UI

```bash
kad ui --db keylinead.db --listen 127.0.0.1:8080
```

No domain to scan yet? Choose **Load sample lab** on the empty Overview page to explore a built-in fake `corp.local`, or run `kad analyze examples/corp-local.json --db '' -o report.html`.

Open `http://127.0.0.1:8080` locally or forward over SSH:

```bash
ssh -L 8080:127.0.0.1:8080 user@jumpbox
```

---

## Capabilities

| Area | What you get |
| :--- | :--- |
| **Collection** | LDAP, SYSVOL and ADCS on every standard scan. `--profile full` adds DC and CA probes, `--all-acls` every object's permissions, `--sweep-hosts` sessions and local groups, `--search-shares` passwords in files on network shares |
| **Offline input** | SharpHound / BloodHound CE, AD Explorer snapshots and DC event logs (`--evtx`) |
| **Posture rules** | 219-rule catalog (218 implemented), scored 0-100. Missing data is reported as `NotEvaluable`, never as a pass |
| **Rule coverage** | Kerberos, ADCS (`ESC1`-`ESC11`, `ESC13`-`ESC17`), delegation, dMSA, GPO and SYSVOL, NTLM relay, missing patches, hybrid identity, SCCM |
| **Attack graph** | Tier-0 paths with no hop limit, ranked by likelihood, plus choke points and Linux/Windows abuse commands per edge |
| **Cypher** | Built-in query engine with 15 presets, no Neo4j |
| **Exports** | HTML, PDF (needs Chrome, Chromium or Edge), JSON, CSV, BloodHound CE `.zip` and a REST API |

```cypher
MATCH p = shortestPath((s {isOwned:true})-[*1..]->(t {isTier0:true})) RETURN p LIMIT 100
```

The [reference](docs/reference.md) covers what each scan option collects, every computed edge, Cypher syntax and how paths are ranked.

---

## CLI Commands

| Command | Purpose |
| :--- | :--- |
| `kad scan` | Connect to a target domain (`passive`, `standard`, or `full`), evaluate rules, build the attack graph, save to SQLite, and export `html`, `pdf`, `json`, `bloodhound`, or `sqlite`. |
| `kad analyze <file.json>` | Evaluate all checks and graph paths on a saved `ScanData` JSON file (`--evtx` adds DC event logs; `kad scan` takes it too). |
| `kad import <bh.zip\|.json>` | Import SharpHound / BloodHound CE output into SQLite for scoring, Cypher and path exploration. |
| `kad snapshot <file.dat>` | Audit an AD Explorer snapshot offline (`--sysvol`, `--evtx`, `--save-scandata`, `--db`, `-o`, `-f`). |
| `kad kerberoast` | Request service tickets for `--spn`, or for every SPN flagged in a stored scan (`--db`, `--scan-id`), and print hashcat-format hashes. Active: needs domain credentials. |
| `kad ui` | Start the embedded Web UI and REST API (`--listen 127.0.0.1:8080`). |
| `kad scans list` | List stored SQLite scans with scores, findings, and path counts. |
| `kad scans diff <old> <new>` | Diff score changes, regressions, and resolved attack paths between two scans. |
| `kad scans simulate <scanId>` | Read-only what-if: score, Tier-0 path counts and exposure after `--fix <testId>` and `--choke-points N`. |
| `kad scans export <scanId>` | Export any stored scan to `bloodhound` (`.zip`), `html`, `pdf`, or `json`. |
| `kad report <scan.json>` | Re-render a standalone HTML report from a saved JSON scan. |

Run `kad <command> --help` for every flag. Databases written by v0.3.0 or later cannot be read by older versions.

---

## Limitations

- **Validate on a lab domain first.** Rules are tested against fixtures and public samples; several newer collectors, certificate logon and `kad kerberoast` have not yet run against a live domain.
- **Some checks need extra collection.** CA, DC and patch checks need `--profile full`; relay paths and host edges also need `--sweep-hosts`.
- **One rule is not implemented** (Entra Conditional Access) and always reports `NotEvaluable`.
- **Likelihoods are estimates** for ranking paths, not measured probabilities.

Details are in the [reference](docs/reference.md#known-limitations).

---

## Responsible Use

Run KeylineAD only against environments you own or are explicitly authorized to assess. Scan output contains sensitive directory data: store `*.db` files, reports, and BloodHound archives securely and never share them unscrubbed.

**REST API:** the `kad ui` API has no authentication and includes destructive operations (delete/clear scans, edit findings) and a BloodHound CE push endpoint that will POST scan data to any caller-supplied URL. It refuses to bind outside loopback by default (set `KEYLINEAD_ALLOW_REMOTE=1` only once you've put it behind your own auth/reverse proxy). To block DNS rebinding, it only answers requests whose `Host` header is `localhost` or a loopback address; on a remote bind it also accepts the listen host (or, for `0.0.0.0`/`::`, the machine's interface addresses and hostname), and `KEYLINEAD_ALLOWED_HOSTS=name1,name2` adds more, such as a reverse proxy's hostname. A browser write (analyze, edit, delete, push) must come from the page's own origin or from one of those names on its default port (`https://name` on 443 or `http://name` on 80); for another port or a fixed scheme write the entry as `https://name:8443`. Interface addresses that a wildcard bind adds never count as such an origin.

**AI brief:** the executive brief is off unless you ask for it with `--ai-brief` (or `KEYLINEAD_AI_REPORT=1`). It then needs `GEMINI_API_KEY` (from the environment, or a `.env` file in the current working directory only) and sends the domain name, score, finding counts and built-in rule names and severities to Google's Gemini API; analyst-written custom findings and directory data are never sent. The brief is labelled as AI-generated in the report.

---

## Contributing

Issues and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) for setup, the source layout, how to add a check, and commit conventions. To report a security problem, see [SECURITY.md](SECURITY.md).

Parts of this project were written with AI assistance.

## License

KeylineAD is released under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for attribution and third-party notes.
