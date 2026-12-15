
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="logo/logo-compact-dark-transparent.png" />
    <source media="(prefers-color-scheme: light)" srcset="logo/logo-compact-transparent.png" />
    <img src="logo/logo-compact-transparent.png" alt="KeylineAD" width="300" />
  </picture>
</p>

<p align="center">
  <strong>Offline-first Active Directory Security Posture Auditor &amp; Attack Graph Workbench</strong>
</p>

<p align="center">
  Single-binary Go CLI (<code>kad</code>), SQLite persistence, BloodHound-style Tier-0 attack graph, Cypher explorer, and standalone HTML reporting — with zero cloud dependencies or login walls.
</p>

---

## Overview

**KeylineAD (`kad`)** evaluates Active Directory security posture across LDAP/LDAPS, SMB/SYSVOL GPOs, ADCS PKI templates, and raw Security Descriptors (`nTSecurityDescriptor`), persists results in local SQLite, maps privilege escalation paths to Tier-0 assets, and serves an embedded offline web UI.

- **Fast CLI (`kad`) & Single Static Binary**: Short, collision-free `kad` command bundling HTML partials, CSS, JavaScript ES modules, SVG/PNG logos, and **Plus Jakarta Sans** font assets via `go:embed`.
- **100% Offline & Air-Gap Friendly**: Runs cleanly on an internal pentest jumpbox over `ssh -L 8080:127.0.0.1:8080` with zero external CDN, Neo4j, or Docker requirements.
- **SQLite Scan History & Drift Diffing**: Store multiple snapshots over time, record analyst overrides and custom crafted findings (`POST /api/v1/scans/{id}/findings`), and compare regressions or resolved Tier-0 paths across scans.
- **Built-In BloodHound Explore & Cypher Engine**: Explore Tier-0 shortest paths, choke points, ADCS escalations, 1st-degree/transitive entity reachability, pre-built Cypher queries, and per-edge **Abuse Info / OPSEC / Remediation** directly in the UI without authentication barriers.
- **SharpHound & BloodHound CE Interoperability**: Import SharpHound `.zip` / `.json` datasets (`kad import`), export BloodHound CE-compatible `.zip` bundles (`kad scans export -f bloodhound`), or optionally push directly to a companion BloodHound CE API instance.

---

## Screenshots

### Executive Posture Dashboard (Ink Dark & Ink Light)

| Dark Theme | Light Theme |
| :---: | :---: |
| ![Overview Dark](docs/screenshots/overview-dark.png) | ![Overview Light](docs/screenshots/overview-light.png) |

### BloodHound-Style Attack Graph Explorer & Findings Inspector

| Attack Graph Explorer | Findings & Verification Inspector |
| :---: | :---: |
| ![Attack Graph](docs/screenshots/attack-graph.png) | ![Findings Inspector](docs/screenshots/findings.png) |

---

## Core Capabilities

| Area | Capabilities |
| :--- | :--- |
| **Directory & Protocol Collection** | LDAP/LDAPS queries (NTLM, Pass-the-Hash `--nthash`, Kerberos `--ccache`), Security Descriptor ACL/ACE binary parser + GUID/SID resolution, SMB/SYSVOL GPO (`GptTmpl.inf`, `Registry.pol`, `Groups.xml` `cpassword`), DC network probes (LDAP signing, LDAPS channel binding, SMB signing, Spooler/WebClient). |
| **Posture Rules & Scoring** | `134`-rule AD security catalog across Authentication, Kerberos, ADCS (ESC1–ESC17), Delegation, GPO/SYSVOL, PAM, and Directory hygiene (unimplemented checks safely tracked as `NotEvaluable`), weighted scoring (`0–100`), Easy-Win tagging, and pentest/remediation guidance. |
| **Attack Graph & Cypher** | Directed Tier-0 path solver, top choke-point ranking, custom Cypher subset engine (`MATCH`, `WHERE`, `shortestPath`, `RETURN`, `LIMIT`), 10 preset BloodHound queries, node tagging (`isOwned`, `isTier0`), entity drill-down API, and interactive HTML5 Canvas UI (`Tier-0 Flow`, `Organic`, `Radial`). |
| **Reporting & Exports** | Self-contained offline HTML executive & technical report, raw JSON snapshot, BloodHound CE `.zip` archive, and REST API (`127.0.0.1:8080`). |

---

## Quick Start

### 1. Install or Build

```bash
# Install directly via Go (installs `kad` into $GOBIN)
go install github.com/Adarsh-S-R/KeylineAD/cmd/kad@latest

# Or clone and build from source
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
kad scan -d corp.local --ccache /tmp/krb5cc_1000 --profile passive
```

### 3. Offline Analysis & SharpHound Import

```bash
# Evaluate a raw ScanData JSON snapshot and store in SQLite
kad analyze scandata.json --db keylinead.db -f html -o report.html

# Import SharpHound / BloodHound CE archive for Cypher & graph exploration
kad import sharphound.zip --db keylinead.db
```

### 4. Launch Local Web UI & API

```bash
kad ui --db keylinead.db --listen 127.0.0.1:8080
```

Open `http://127.0.0.1:8080` in your browser (or forward over SSH from an engagement jumpbox):

```bash
ssh -L 8080:127.0.0.1:8080 user@jumpbox
```

---

## CLI Reference

| Command | Description |
| :--- | :--- |
| `kad scan` | Connect to target domain (`passive`, `standard`, or `full`), evaluate posture rules, build attack graph, save to SQLite, and export `html`, `json`, `bloodhound`, or `sqlite`. |
| `kad analyze <file.json>` | Run all posture checks and attack graph resolution on an offline `ScanData` JSON snapshot. |
| `kad import <bh.zip\|.json>` | Import SharpHound / BloodHound CE data into SQLite for Cypher and path exploration. |
| `kad ui` | Start the local REST API and embedded Web UI server (`--listen 127.0.0.1:8080`). |
| `kad scans list` | List stored scans in SQLite with scores, vulnerable counts, and Tier-0 path counts. |
| `kad scans diff <old> <new>` | Compare score delta, regressions, and resolved attack paths between two scans. |
| `kad scans export <scanId>` | Export any stored scan to `bloodhound` (`.zip`), `html`, or `json`. |
| `kad report <scan.json>` | Re-render a standalone HTML report from an existing scan JSON file. |

---

## Architecture

```text
KeylineAD/
├── cmd/kad/                # Cobra CLI entrypoint (scan, analyze, import, ui, scans, report)
├── docs/screenshots/       # Web UI screenshots rendered in this README
├── internal/
│   ├── acl/                # Raw nTSecurityDescriptor parser, rights decoder, SID resolver
│   ├── api/                # Go 1.22 net/http REST API + embedded UI router
│   ├── checks/             # Posture evaluation engine, guidance, and rule catalog implementations
│   ├── collector/          # LDAP/LDAPS client, SYSVOL/GPO parsers, DC network probes
│   ├── config/             # 134-rule catalog metadata, weights, and severity tiers
│   ├── graph/              # Tier-0 attack graph builder, pathfinder, choke points, Cypher engine
│   ├── input/              # SharpHound / BloodHound CE archive & JSON importer
│   ├── model/              # Core ScanConfig, ScanData, CheckResult, and AD object structs
│   ├── output/             # Single-file HTML report renderer, JSON writer, BloodHound CE exporter
│   ├── scoring/            # Posture score calculation and severity summaries
│   ├── store/              # Pure-Go SQLite persistence (scans, findings, overrides, graph edges)
│   └── ui/                 # Embedded web UI (HTML partials, Ink dark/light CSS, ES modules, fonts)
└── logo/                   # SVG, PNG, and favicon brand assets
```

---

## Testing & Verification

```bash
go test -v ./...
go vet ./...
```
