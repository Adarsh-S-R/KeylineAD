<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="logo/logo-compact-dark-transparent.png" />
    <source media="(prefers-color-scheme: light)" srcset="logo/logo-compact-transparent.png" />
    <img src="logo/logo-compact-transparent.png" alt="KeylineAD" width="300" />
  </picture>
</p>

<p align="center">
  <strong>Active Directory Security Posture Auditor &amp; Attack Graph Workbench</strong>
</p>

<p align="center">
  Single-binary Go CLI (<code>kad</code>), local SQLite store, Tier-0 attack graph, Cypher explorer, and offline HTML reports.
</p>

---

## Overview

**KeylineAD (`kad`)** audits Active Directory configuration and privilege escalation paths across LDAP/LDAPS, SMB/SYSVOL GPOs, ADCS PKI templates, and raw Security Descriptors (`nTSecurityDescriptor`). Results are saved in a local SQLite database and inspected through an embedded web UI without external services, Neo4j, or login setup.

- **Single binary (`kad`)**: Web UI partials, CSS, JavaScript ES modules, logos, and fonts are embedded directly into the Go binary via `go:embed`.
- **Jumpbox and air-gap friendly**: Run headless from a pentest pivot and forward the local UI port over SSH (`ssh -L 8080:127.0.0.1:8080 user@jumpbox`).
- **Scan history & analyst overrides**: Compare score and Tier-0 path drift across SQLite snapshots, adjust check outcomes/severities, or add custom pentest findings (`POST /api/v1/scans/{id}/findings`).
- **Built-in attack graph & Cypher engine**: Trace shortest paths to Tier-0, rank remediation choke points, run Cypher queries, toggle full-screen BloodHound-style graph exploration, search any AD entity, and copy per-edge Linux/Windows abuse commands and remediation notes directly inside the UI.
- **SharpHound & BloodHound CE support**: Import SharpHound `.zip` / `.json` captures (`kad import`), export BloodHound CE `.zip` archives (`kad scans export -f bloodhound`), or upload directly to a running BloodHound CE instance.

---

## Screenshots

### Posture Dashboard (Dark & Light Themes)

| Dark Theme | Light Theme |
| :---: | :---: |
| ![Overview Dark](docs/screenshots/overview-dark.png) | ![Overview Light](docs/screenshots/overview-light.png) |

### Attack Graph Explorer, Full-Screen Mode & Findings Inspector

| Attack Graph Explorer | Full-Screen BloodHound Mode |
| :---: | :---: |
| ![Attack Graph](docs/screenshots/attack-graph.png) | ![Attack Graph Full Screen](docs/screenshots/attack-graph-fullscreen.png) |

| Findings & Verification Inspector |
| :---: |
| ![Findings Inspector](docs/screenshots/findings.png) |

---

## Capabilities

| Component | Details |
| :--- | :--- |
| **Collection & Parsing** | LDAP/LDAPS (password, `--nthash` NTLM pass-the-hash, `--ccache` Kerberos; `--ccache` needs the DC hostname in `-s`), automatic SMB SYSVOL fetch (`--sysvol` overrides with a local copy), optional `--all-acls` DACL collection for multi-hop ACL paths, binary `nTSecurityDescriptor` ACL/ACE parser with SID resolution, SYSVOL/GPO parsers (`GptTmpl.inf`, `Registry.pol`, `Groups.xml` `cpassword`), and DC protocol probes with `--profile full` (LDAP signing, LDAPS channel binding, SMB signing, SMBv1). |
| **Posture Rules & Scoring** | `134`-rule parity catalog plus `6` KeylineAD-native rules (`kad-*` IDs, scored separately so they never alter the parity score) covering Authentication, Kerberos, ADCS (`ESC1`-`ESC17`), Delegation, GPO/SYSVOL, PAM, and Directory hygiene (rules that need data we cannot collect yet report `NotEvaluable` with the reason; 115 of 134 parity rules are implemented), weighted scoring (`0-100`), easy-win flags, and pentest/remediation notes. |
| **Attack Graph & Cypher** | Tier-0 shortest-path solver, choke-point ranking, Cypher subset engine (`MATCH`, `WHERE`, `shortestPath`, `RETURN`, `LIMIT`), 14 preset queries, `isOwned` / `isTier0` tagging, entity drill-down API, target-aware Linux/Windows edge abuse command generator, full-screen interactive canvas (`Tier-0 Flow`, `Organic`, `Radial`). |
| **Reporting & Exports** | Standalone single-file HTML report, raw ScanData JSON export, BloodHound CE `.zip` export, and REST API (`127.0.0.1:8080`). |

---

## Quick Start

### 1. Install or Build

```bash
# Install via Go (places `kad` in $GOBIN)
go install github.com/Adarsh-S-R/KeylineAD/cmd/kad@latest

# Or build from source
git clone https://github.com/Adarsh-S-R/KeylineAD.git
cd KeylineAD
go build -o kad ./cmd/kad
```

### 2. Run an Active Directory Scan

```bash
# Standard scan (LDAP + protocol probes + SYSVOL), persisted to SQLite + HTML report
kad scan -d corp.local -s 10.10.10.10 -u svc_audit -p 'Password!' \
  --db keylinead.db -o corp_report.html

# Pass-the-Hash or Kerberos ccache
kad scan -d corp.local -u admin --nthash <nt_hash> --profile full -f bloodhound -o bh_export.zip
kad scan -d corp.local -s dc01.corp.local --ccache /tmp/krb5cc_1000 --profile passive
```

### 3. Offline Analysis & SharpHound Import

```bash
# Evaluate an offline ScanData JSON snapshot and store in SQLite
kad analyze scandata.json --db keylinead.db -f html -o report.html

# Import SharpHound / BloodHound CE archive for Cypher and path analysis
kad import sharphound.zip --db keylinead.db
```

### 4. Start Web UI & API

```bash
kad ui --db keylinead.db --listen 127.0.0.1:8080
```

Open `http://127.0.0.1:8080` locally or forward over SSH:

```bash
ssh -L 8080:127.0.0.1:8080 user@jumpbox
```

---

## CLI Commands

| Command | Purpose |
| :--- | :--- |
| `kad scan` | Connect to a target domain (`passive`, `standard`, or `full`), evaluate rules, build the attack graph, save to SQLite, and export `html`, `json`, `bloodhound`, or `sqlite`. |
| `kad analyze <file.json>` | Evaluate all checks and graph paths on a saved `ScanData` JSON file. |
| `kad import <bh.zip\|.json>` | Import SharpHound / BloodHound CE output into SQLite for Cypher and path exploration. |
| `kad ui` | Start the embedded Web UI and REST API (`--listen 127.0.0.1:8080`). |
| `kad scans list` | List stored SQLite scans with scores, findings, and path counts. |
| `kad scans diff <old> <new>` | Diff score changes, regressions, and resolved attack paths between two scans. |
| `kad scans simulate <scanId>` | Read-only what-if: score and Tier-0 path counts after `--fix <testId>` and `--choke-points N`. |
| `kad scans export <scanId>` | Export any stored scan to `bloodhound` (`.zip`), `html`, or `json`. |
| `kad report <scan.json>` | Re-render a standalone HTML report from a saved JSON scan. |

---

## Project Layout

```text
KeylineAD/
├── cmd/kad/                # CLI entrypoint (scan, analyze, import, ui, scans, report)
├── docs/screenshots/       # Web UI screenshots used in this README
├── internal/
│   ├── acl/                # Raw nTSecurityDescriptor parser, rights decoder, SID resolver
│   ├── api/                # net/http REST API + embedded UI router
│   ├── checks/             # Posture evaluation engine, guidance, and rule checks
│   ├── collector/          # LDAP/LDAPS client, SYSVOL/GPO parsers, DC probes
│   ├── config/             # 134-rule parity catalog + KeylineAD-native rules, weights, and severities
│   ├── graph/              # Tier-0 attack graph builder, pathfinder, choke points, Cypher engine
│   ├── input/              # SharpHound / BloodHound CE importer
│   ├── model/              # ScanConfig, ScanData, CheckResult, and AD structs
│   ├── output/             # Single-file HTML report, JSON writer, BloodHound CE exporter
│   ├── scoring/            # Posture scoring and severity summaries
│   ├── store/              # Pure-Go SQLite storage (scans, findings, overrides, graph)
│   └── ui/                 # Embedded Web UI (HTML partials, CSS, ES modules, fonts)
└── logo/                   # SVG, PNG, and favicon assets
```

---

## Tests

```bash
go test -v ./...
go vet ./...
```
