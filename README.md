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
  <a href="#path-ranking">Path ranking</a> ·
  <a href="#known-limitations">Limitations</a> ·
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
- **Reports:** self-contained HTML, print-ready PDF, and BloodHound CE export or direct upload.

---

## Screenshots

### Posture Dashboard (Dark & Light Themes)

| Dark Theme | Light Theme |
| :---: | :---: |
| ![Overview Dark](docs/screenshots/overview-dark.webp) | ![Overview Light](docs/screenshots/overview-light.webp) |

### Attack Graph Explorer

| Dark Theme | Light Theme |
| :---: | :---: |
| ![Attack Graph Dark](docs/screenshots/attack-graph-dark.webp) | ![Attack Graph Light](docs/screenshots/attack-graph-light.webp) |

### Findings & Verification Inspector

| Dark Theme | Light Theme |
| :---: | :---: |
| ![Findings Dark](docs/screenshots/findings-dark.webp) | ![Findings Light](docs/screenshots/findings-light.webp) |

### Inventory

| Dark Theme | Light Theme |
| :---: | :---: |
| ![Inventory Dark](docs/screenshots/inventory-dark.webp) | ![Inventory Light](docs/screenshots/inventory-light.webp) |

### Report Export

![Report](docs/screenshots/report.webp)

---

## Quick Start

### 1. Install

```bash
# Download a prebuilt archive (Linux, macOS, Windows) from GitHub Releases when tagged,
# or install via Go (places `kad` in $GOBIN):
go install github.com/Adarsh-S-R/KeylineAD/cmd/kad@latest

# Or build from source (CGO_ENABLED=0 standalone binary)
git clone https://github.com/Adarsh-S-R/KeylineAD.git
cd KeylineAD
CGO_ENABLED=0 go build -o kad ./cmd/kad
```

### 2. Scan a domain

```bash
# Standard scan: LDAP + SYSVOL, saved to SQLite with an HTML report
kad scan -d corp.local -s 10.10.10.10 -u svc_audit -p 'Password!' \
  --db keylinead.db -o corp_report.html

# Deepest scan: DC probes, full DACLs and a host sweep
kad scan -d corp.local -s 10.10.10.10 -u svc_audit -p 'Password!' \
  --profile full --all-acls --sweep-hosts --db keylinead.db

# Pass-the-Hash or Kerberos ccache
kad scan -d corp.local -s 10.10.10.10 -u admin --nthash <nt_hash> --profile full -f bloodhound -o bh_export.zip
kad scan -d corp.local -s dc01.corp.local --ccache /tmp/krb5cc_1000 --profile passive

# Client certificate (PFX, or --cert/--key in PEM form)
kad scan -d corp.local -s dc01.corp.local --pfx svc_audit.pfx --pfx-pass '<pass>'
```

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

<details>
<summary><b>Notes on snapshots and event logs</b></summary>

`kad snapshot` parses the snapshot (format ported from [ADExplorerSnapshot.py](https://github.com/c3c/ADExplorerSnapshot.py), MIT) into an in-memory directory and runs every LDAP collector against it, so a snapshot is audited by the same code as a live scan. Snapshots have no constructed attributes, wire probes or host sweeps, so replication metadata, DC/CA probe and sweep rules report `NotEvaluable`; AD Explorer also leaves out attributes it could not read (some accounts may lack `userAccountControl`).

`--evtx` reads `.evtx` files (folders are searched recursively) locally (KeylineAD's own BinXML parser) and summarizes 4624 NTLMv1/LM logons (anonymous null sessions excluded), NTLM/Operational 8004, Directory Service 2887/2889/3039 and Kerberos Key Distribution Center 201-209. Rules say when a log they need was not given.

</details>

### 4. Preview fixes

```bash
# Score and Tier-0 path impact of fixing one finding plus the 3 highest-impact choke points
kad scans simulate KL-1234567890 --db keylinead.db --fix <testId> --choke-points 3
```

### 5. Open the web UI

```bash
kad ui --db keylinead.db --listen 127.0.0.1:8080
```

No domain to scan yet? On the empty Overview page, **Load sample lab** analyzes a built-in fake `corp.local` dataset so you can explore findings and Tier-0 paths. Almost the same data is in [`examples/corp-local.json`](examples/corp-local.json) for the CLI (the web sample also has an AD site and a collection-coverage record, so the site node and the Overview's *What this scan collected* card have something to show).

Open `http://127.0.0.1:8080` locally or forward over SSH:

```bash
ssh -L 8080:127.0.0.1:8080 user@jumpbox
```

---

## Capabilities

| Area | What you get |
| :--- | :--- |
| [**Collection**](#collection) | Live LDAP, SMB/SYSVOL and RPC, or offline from SharpHound, AD Explorer and event logs |
| [**Posture rules**](#posture-rules) | 200-rule catalog (195 implemented), scored 0-100 |
| [**Attack graph**](#attack-graph) | Tier-0 paths with no hop limit, ranked by likelihood, plus choke points |
| [**Cypher**](#cypher) | Built-in query engine with 15 presets, no Neo4j |
| [**Reports and exports**](#reports-and-exports) | HTML, PDF, JSON, CSV, BloodHound CE `.zip` and a REST API |

### Collection

**Authentication:** password, `--nthash` (NTLM pass-the-hash), `--ccache` (Kerberos; needs the DC hostname in `-s`), or a client certificate with `--pfx` or `--cert`/`--key` (LDAPS only; the scan stops if the DC does not map the certificate to an account).

**Transport:** LDAPS is tried first with certificate verification (`--tls-verify=true` by default). TLS verification failures always fail closed. Plaintext LDAP (`389`) fallback for password binds requires `--insecure-ldap`.

| Source | Enabled by | Collects |
| :--- | :--- | :--- |
| LDAP | every scan | Directory objects, security descriptors, ADCS, GPO links, DNS zones, replication metadata, SCCM, hybrid identity, managed service accounts, shadow principals, authentication policies and silos |
| SYSVOL | `standard` and `full` profiles over SMB (password or `--nthash`), or `--sysvol` for a local copy | GPO settings, logon scripts and, over SMB only, NTFS permissions |
| Full DACLs | `--all-acls` | Object DACLs for multi-hop ACL paths |
| DC and CA probes | `--profile full` | Signing, channel binding, SMB, registry, patch level, WSUS, DNS transfer and coercion checks |
| Host sweep | `--sweep-hosts` | Sessions, local groups, AutoLogon credentials and exposed services on reachable computers |
| Offline | `kad import`, `kad snapshot`, `--evtx` | SharpHound / BloodHound CE, AD Explorer snapshots, DC event logs |

<details>
<summary><b>LDAP and SYSVOL details</b></summary>

- **Parsers:** binary `nTSecurityDescriptor`, DNS `dNSProperty` and CA X.509 certificate metadata.
- **ADCS:** the NTAuth store and CA certificate thumbprints.
- **GPO scope:** `gPLink` disabled/enforced options and link paths on the domain root, OUs and sites; GPO `flags`; Block Inheritance; site DACLs; the DC-to-site map; WMI filters and each GPO's `gPCWQLFilter`.
- **GPO files:** `GptTmpl.inf` (including Restricted Groups), `Registry.pol`, and `Groups.xml` (`cpassword` and local groups).
- **Replication metadata:** `msDS-ReplAttributeMetaData` for the domain root, AdminSDHolder, and sensitive accounts, groups, DCs and GPOs.
- **SCCM:** the `System Management` container, sites, management points and WDS PXE service connection points.
- **Hybrid identity:** `mS-DS-ConsistencyGuid` presence, and the Entra Connect server named in the `MSOL_` account's description.
- **SYSVOL permissions:** NTFS owner and DACL (`READ_CONTROL` only) of the SYSVOL root, Policies, NETLOGON scripts, GPO folders, policy files and GPO scripts.

</details>

<details>
<summary><b>DC and CA probes (<code>--profile full</code>)</b></summary>

- **LDAP:** signing, LDAPS channel binding and null-base RootDSE.
- **SMB:** signing, SMBv1, and Guest or null-session shares.
- **ADCS:** `/certsrv/` for `ESC8`, and the CA's own security descriptor.
- **Remote registry (MS-RRP):** CA, KDC, Schannel, Netlogon, NTDS, Lsa and LanmanServer settings, plus OS build and UBR on DCs and CA servers.
- **Kerberos:** the KDC's `DefaultDomainSupportedEncTypes`, `RC4DefaultDisablementPhase` and armoring policy.
- **WSUS:** TLS configuration.
- **DNS zone transfer:** one unauthenticated AXFR request per AD-integrated zone, reading the first reply only.
- **Coercion surface:** MS-EFSR, MS-RPRN, MS-DFSNM, MS-FSRVP and MS-EVEN reachability. The empty-body RPC calls are rejected before the method runs, so no authentication is ever triggered.

</details>

<details>
<summary><b>Host sweep (<code>--sweep-hosts</code>)</b></summary>

- **Needs a domain credential:** active sessions, local Admin/RDP/WinRM/DCOM groups, and cleartext AutoLogon credentials (stored redacted unless `--reveal-secrets`).
- **Unauthenticated probes:** SMB signing, WebClient (WebDAV), VNC, SNMP default communities, anonymous FTP, Telnet, outdated or weak SSH banners, and Redis/MongoDB without authentication.

`kad scan` itself still needs a domain credential to reach the sweep step.

</details>

### Posture rules

Rules have stable `kad-<area>-<nnn>` IDs, easy-win flags, and pentest and remediation notes.

| Area | Covers |
| :--- | :--- |
| **Authentication and Kerberos** | Roastable accounts, RC4 defaults (KB5073381), Kerberos armoring, SPN/UPN hygiene (UPN collisions, invisible-Unicode names, possible ghost SPNs), credential roaming |
| **ADCS** | `ESC1`-`ESC11` and `ESC13`-`ESC17`, certificate mapping (`StrongCertificateBindingEnforcement`, `CertificateMappingMethods`, `altSecurityIdentities`), Certighost, CA audit settings |
| **Privileged access** | Delegation, PAM, owner implicit rights, dMSA abuse (BadSuccessor, migrated dMSAs, KDS root key readers), PAM shadow principals, authentication policy and silo coverage of Tier-0 users |
| **Group Policy and SYSVOL** | Link and path tampering, GPOs that apply nowhere, WMI filters, NTFS permissions on GPO files and scripts, RODC write access, off-SYSVOL logon scripts, cleartext credentials in NETLOGON scripts |
| **NTLM and network** | Coercion, coerce-and-relay, DNS zone transfers, exposed FTP/Telnet/SSH/Redis/MongoDB |
| **Patching and lifecycle** | DC and CA builds against a reviewed table of AD-relevant CVEs (`internal/patchlevel`); end-of-support DCs, CA servers and member computers |
| **Directory hygiene** | Last AD backup (`dSASignature`), `pwdLastSet` refreshed without a password change, recent sensitive changes on Tier-0 objects |
| **Hybrid identity and SCCM** | SyncJacking, Entra Connect account or server control, Seamless SSO key age, `CN=System Management` writes, site-system takeover, PXE servers |
| **DC event logs** (`--evtx`) | NTLMv1/LM logons, unsigned or cleartext LDAP binds, LDAPS without channel binding, KDC-logged RC4 use |

**Scoring**

- Missing data never counts as a pass: the rule reports `NotEvaluable` with the exact reason.
- Scores round down to a whole number, stay below 100 while any rule fails, and show as N/A when no rule could be evaluated.

<details>
<summary><b>How false positives are limited</b></summary>

- GPO-based rules only read GPOs that actually apply (enabled link, computer settings on), and DC-scoped rules use the winning GPO per DC.
- Template ESC rules only fire when a non-Tier-0 principal can enroll in the template and at a publishing CA. Logon-based ESCs also require the CA to be in NTAuth.
- GPO tampering covers `gPLink` writes on Tier-0 scope, OUned-style foreign or dangling links, GPOddity-style redirected `gPCFileSysPath`, and GPO/SYSVOL folder mismatches.
- Hybrid checks look at writes on synced accounts' source anchor or UPN, and read the Seamless SSO key age from `unicodePwd` metadata.
- WMI filter rules cover writable filters and DC GPOs excluded by their own filter.

</details>

### Attack graph

- **Paths:** every principal keeps its most likely route to Tier-0 at any depth. The 250 riskiest (owned first, then most likely, then shortest) are drawn in full with up to 3 alternatives.
- **Search and export:** the **Paths** tab searches all routes. The API pages them at `GET /api/v1/scans/{id}/paths?q=&offset=&limit=` and exports them at `GET /api/v1/scans/{id}/export/paths.csv`.
- **Choke points:** each candidate edge is removed and the graph solved again, measuring principals cut off, principals left with less likely routes, and the drop in exposure.
- **Explorer:** full-screen canvas with `Tier-0 Flow`, `Organic` and `Radial` layouts, `isOwned` / `isTier0` tagging, entity drill-down, and Linux/Windows abuse commands per edge.

The solver is a triage tool, not exhaustive path enumeration. Disabled accounts are never starts or hops. See [Path ranking](#path-ranking) for how likelihood works.

<details>
<summary><b>Computed edges</b></summary>

| Group | Edges |
| :--- | :--- |
| **Ownership** | `Owns`, `OwnsLimitedRights`, `WriteOwnerLimitedRights` (honouring `BlockOwnerImplicitRights` and OWNER RIGHTS ACEs) |
| **dMSA** | `BadSuccessor`, and `ReadGMSAPassword` for dMSA password readers |
| **Standalone MSA** | `DumpSMSAPassword` from each computer the account is installed on |
| **PAM trust** | `HasShadowPrincipal` from shadow principal members to the group whose SID they receive |
| **Coerce-and-relay** | `CoerceAndRelayNTLMToSMB`, `ToLDAP`, `ToLDAPS`, `ToADCS`, `ToADCSRPC` (BloodHound CE names) |
| **Host access** | `AdminTo`, `CanRDP`, `CanPSRemote`, `ExecuteDCOM`, `HasSession` |
| **Group Policy** | `WriteGPLink` on OUs, the domain root and AD sites |
| **Replication** | `DCSync`, only for principals holding both `GetChanges` and `GetChangesAll`, including through groups. The single rights are drawn but never traversed |
| **ADCS** | `GoldenCert` (CA host to its domain); `ESC9`, `ESC10` and `ESC16` (write over an account that can enroll, when DC registry values show a weak certificate mapping) |
| **Trusts** | `SpoofSIDHistory` (no SID filtering; `CrossForestTrust` in older scans), `AbuseTGTDelegation` (inbound cross-forest or external trust with TGT delegation enabled) |
| **Structure** | `Contains` from containers and the domain root, `HasSIDHistory`, `CoerceToTGT`, and Domain Users / Domain Computers -> Authenticated Users -> Everyone |

Host access edges come from Restricted Groups and GPP local groups (scoped to the computers each GPO applies to), from `--sweep-hosts`, or from SharpHound CE / bloodhound.py `LocalGroups`, `UserRights`, `GPOChanges` and `sessions.json`. `CanRDP` from SharpHound needs `SeRemoteInteractiveLogonRight`.

</details>

<details>
<summary><b>What counts as Tier-0</b></summary>

Tier-0 follows BloodHound CE's Tier Zero selectors and their expansion, not a stale `adminCount`:

- members of Tier-0 groups
- OU ancestors of Tier-0 objects, and container ancestors that inherit
- GPOs linked to Tier-0 OUs and domain roots
- enterprise CA hosts, RODCs, Cert Publishers and the other default selectors

Certificate templates stay ordinary nodes, because kad models ADCS paths as `Enroll` -> template -> `ESCn` -> CA. Unconstrained-delegation hosts are tagged high value and get a `CoerceToTGT` edge to their domain. A merged multi-domain export keeps every domain, with its own names, Tier-0 groups, GPO links and trusts.

</details>

### Cypher

```cypher
MATCH p = shortestPath((s {isOwned:true})-[*1..]->(t {isTier0:true})) RETURN p LIMIT 100
```

- **Supported:** `MATCH`, `shortestPath`, variable-length `[*1..N]`, `WHERE` with `AND`/`OR`/`NOT` and `=`, `<>`, `CONTAINS`, `STARTS WITH`, `=~`, `RETURN` including `count()`, and `LIMIT`. Unsupported syntax returns an error rather than being ignored.
- **Presets:** 15 queries covering:
  - ACLs: `GenericAll`, `WriteDacl`, `WriteOwner`, `AddMember`, `AddSelf`, `WriteAltSecurityIdentities`
  - ADCS: `ESC1`-`ESC4`, `ESC6`-`ESC11`, `ESC13`, `ESC16`, `GoldenCert`
  - Delegation: `AllowedToDelegate` (T2A4D distinction) and `AllowedToAct`
  - GPO links, Kerberoast/AS-REP, shadow credentials and `--sweep-hosts` sessions
- **Depth:** `shortestPath` with an open bound (`[*1..]`) searches as deep as real paths go; an explicit bound allows up to 8 hops. The UI path finder has no depth limit for shortest paths. Listing all paths goes up to 8 hops and stops after 40 paths, 200k search steps or two seconds.

### Reports and exports

| Format | Notes |
| :--- | :--- |
| **HTML** | Standalone single-file report |
| **PDF** | Print-ready A4 dossier with cover, table of contents and severity-coded findings. Needs local Chrome, Chromium or (on Windows) Edge on `PATH` |
| **JSON** | Full scan result. `kad analyze` accepts this file back, or a raw `ScanData` object |
| **CSV** | Every stored Tier-0 route, from the web UI or API |
| **BloodHound CE** | `.zip` archive for import into BloodHound CE |
| **REST API** | Served by `kad ui` on `127.0.0.1:8080` |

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

Try the CLI without a domain: `kad analyze examples/corp-local.json --db '' -o report.html` analyzes the bundled fake `corp.local` lab (the web UI's sample data) and writes a report. With `--db ''` and no `-o`, `kad analyze` writes `report.html` and always prints the score and Tier-0 path summary.

**Import limits:** files are streamed, up to 1 GiB each (about 500,000 users), and a UTF-8 byte-order mark is accepted. A cut-off or corrupted file stops the import unless `--allow-partial` is given. A 100,000-user import peaks at about 1.8 GB of memory and takes about 34 MB on disk, because scan data and the graph are stored gzip-compressed (streamed into the compressor when built with Go 1.27 or later).

> Databases written by v0.3.0 or later cannot be read by older versions. Older databases still open normally.

---

## Path ranking

Reachability alone treats "member of a group with `GenericAll` on Domain Admins" the same as "a session on a server that someone might log on to". KeylineAD weights each edge with a likelihood estimate and ranks routes by the product of their edges:

- **Edge likelihood**: structural edges (`MemberOf`, `Contains`, `GPLink`, `DCSync`) are `1.0`; full-control rights (`GenericAll`, `AddMember`, `ReadGMSAPassword`) about `0.95`; rights that need a second condition score lower (`WriteSPN` `0.65` because the password must crack, `HasSession` `0.55` because the session may be gone and LSASS dumping meets EDR, coerce-and-relay `0.5`-`0.6`, `ReadBitLockerRecovery` `0.35`, `CrossForestTrust` `0.3`). GPO-derived local admin and logon rights are discounted by 15%. The full table is in `internal/graph/likelihood.go`. These are KeylineAD's estimates for ranking, not measured probabilities.
- **Paths**: each principal keeps its most likely route (fewest hops breaks ties) and up to 3 alternative loop-free routes (Yen's k-shortest paths on `-log(likelihood)`), each with its own `likelihood`. Kept paths get a `riskRank` (1 = most likely) and the HTML report lists them in that order.
- **Exposure**: `stats.exposure` sums, over every principal that can reach Tier-0, the likelihood of its best route; `stats.likelyPaths` counts principals whose best route is at least 50% likely. Exposure drops when a fix makes routes harder even if they still exist, so `kad scans simulate` reports it before and after alongside the path count.
- **Choke points**: candidates are ranked by how much likely traffic passes through them, then each is removed and the solver runs again. `pathsCount` is principals cut off, `pathsWeakened` principals left with only less likely routes, and `exposureReduction` the measured drop. An edge that only weakens routes is still listed, after the ones that cut.

---

## Project Layout

<details>
<summary><b>Show the source tree</b></summary>

```text
KeylineAD/
├── cmd/kad/                # CLI entrypoint (scan, analyze, import, snapshot, kerberoast, ui, scans, report)
├── docs/                   # Screenshots used by this README
├── internal/
│   ├── acl/                # Raw nTSecurityDescriptor parser, rights decoder, SID resolver, owner-rights model
│   ├── adcs/               # Template/CA enrollment and NTAuth logic shared by rules and graph
│   ├── adexplorer/         # AD Explorer snapshot (.dat) reader
│   ├── api/                # net/http REST API + embedded UI router
│   ├── checks/             # Posture evaluation engine, guidance, and rule checks
│   ├── collector/          # LDAP/LDAPS client, SYSVOL/GPO parsers, DC probes
│   ├── config/             # Rule catalog (IDs, weights, severities) and pending-rule reasons
│   ├── dmsa/               # Windows Server 2025 dMSA (BadSuccessor) logic
│   ├── evtx/               # Windows event log (.evtx) and BinXML reader
│   ├── gposcope/           # Which GPOs apply where (link options, enforced, Block Inheritance, DC site links, WMI filters)
│   ├── graph/              # Tier-0 attack graph builder, pathfinder, choke points, Cypher engine
│   ├── input/              # SharpHound / BloodHound CE importer
│   ├── kerberoast/         # Service ticket requests and hashcat-format output
│   ├── model/              # ScanConfig, ScanData, CheckResult, and AD structs
│   ├── patchlevel/         # AD-relevant CVE table and first fixed builds
│   ├── relay/              # NTLM coerce-and-relay path conditions
│   ├── output/             # Single-file HTML report, vector PDF exporter (headless Chrome), JSON writer, BloodHound CE exporter
│   ├── simulate/           # Read-only remediation what-if simulator
│   ├── scoring/            # Posture scoring and severity summaries
│   ├── store/              # Pure-Go SQLite storage (scans, findings, overrides, graph)
│   ├── telemetry/          # DC event log summary for the NTLM, LDAP binding and RC4 rules
│   └── ui/                 # Embedded Web UI (HTML partials, CSS, ES modules, fonts)
└── logo/                   # SVG, PNG, and favicon assets
```

</details>

---

## Known Limitations

### Needs extra collection

- ADCS checks `ESC6`, `ESC8`, `ESC10`, `ESC11`, and `ESC16` need DC/CA registry (KDC, Schannel, CA Policy/InterfaceFlags) or `/certsrv/` HTTP data; `--profile full` collects this remotely via MS-RRP and HTTP probing, otherwise they report `NotEvaluable` unless supplied via `kad analyze` JSON. Use `--all-acls` alongside `--profile full` so user/computer DACLs (e.g., `ESC14` `altSecurityIdentities`, `AddSelf`, multi-hop ACLs) are also collected.
- Patch-level rules (`kad-cfg-049`, `kad-cfg-050`) need the OS build and UBR that `--profile full` reads over remote registry; they compare them with Microsoft's first fixed build per CVE (see `internal/patchlevel`, table review date in the rule guidance) and cannot see hotpatch-only installs or manual mitigations.
- Coerce-and-relay paths are only as complete as the signals behind them: DC signing and channel binding need `--profile full`, member-host SMB signing, local admins and WebClient need `--sweep-hosts`, and the coercion probe on member hosts needs both. Outgoing-NTLM restrictions are read from GPOs only (not from host registry), and AD site links are not used to pick a computer's GPOs.
- Host edges (`AdminTo`, `HasSession`, `CanRDP`) and workstation SMB signing checks come from `--sweep-hosts` (SRVSVC session enum + SAMR local-group membership + SMB2 negotiate) or a SharpHound import.
- Five rules have no implementation yet (requiring Entra ID cloud APIs, DRS/DFSR RPC replication state, network topology, or WSUS client registry) and always report `NotEvaluable`; the in-app Docs page lists each one with its reason. SYSVOL permission rules need the SMB SYSVOL fetch (a `--sysvol` copy does not keep NTFS ACLs), and event-log rules need `--evtx`.

### How data is interpreted

- NETLOGON logon scripts (`SYSVOL\<domain>\scripts`, rule `kad-cfg-072`) are read with SYSVOL, over SMB or from a `--sysvol` copy that includes the `scripts` folder; the line is stored with the secret masked. Only literal values in places that take a password count (`net use ... /user:`, `schtasks /rp`, PsExec `-p`, `/password:` switches, `ConvertTo-SecureString` from a literal, password variables, passwords written in comments); variables, prompts and switches are skipped, so a credential built at run time is not seen.
- End-of-support rules (`kad-cfg-051` for DCs and CA servers, `kad-cfg-071` for member computers) judge Windows only, from `operatingSystem` and the build in `operatingSystemVersion`; Windows 10/11 use Enterprise/Education dates and paid ESU is noted, not counted as support. Samba DCs answer version queries as Windows 6.1 build 7600, so kad ignores the build on any DC whose `operatingSystem` is not Windows and leaves Windows-only verdicts (support dates, the KDC RC4 default) to the vendor.
- Edge likelihoods are KeylineAD's estimates per edge kind (see [Path ranking](#path-ranking)), not measured probabilities; use them to rank, not to promise.
- WMI filters are evaluated only when they test `Win32_OperatingSystem.ProductType`; any other filter keeps the GPO, as before. Member computers get no site-linked GPOs (their site depends on their IP and the subnet objects); DCs do.

### Test coverage

- Replication metadata, hybrid identity, SCCM, WMI filter, SYSVOL permission, snapshot and event-log support are unit-tested against fixtures, the snapshot reader against a public DetectionLab snapshot and the event-log reader against public sample logs. They have not yet been run against a live lab domain.
- Checks are unit-tested against fixtures. Validate results on a lab domain before relying on them.
- `kad kerberoast` has no automated tests yet and has not been run against a live KDC.
- Certificate logon is tested against a local TLS server, not yet against a live DC.

---

## Responsible Use

Run KeylineAD only against environments you own or are explicitly authorized to assess. Scan output contains sensitive directory data: store `*.db` files, reports, and BloodHound archives securely and never share them unscrubbed.

**REST API:** the `kad ui` API has no authentication and includes destructive operations (delete/clear scans, edit findings) and a BloodHound CE push endpoint that will POST scan data to any caller-supplied URL. It refuses to bind outside loopback by default (set `KEYLINEAD_ALLOW_REMOTE=1` only once you've put it behind your own auth/reverse proxy). To block DNS rebinding, it only answers requests whose `Host` header is `localhost` or a loopback address; on a remote bind it also accepts the listen host (or, for `0.0.0.0`/`::`, the machine's interface addresses and hostname), and `KEYLINEAD_ALLOWED_HOSTS=name1,name2` adds more, such as a reverse proxy's hostname.

**AI brief:** the executive brief is off unless you ask for it with `--ai-brief` (or `KEYLINEAD_AI_REPORT=1`). It then needs `GEMINI_API_KEY` (from the environment, or a `.env` file in the current working directory only) and sends the domain name, score, finding counts and built-in rule names and severities to Google's Gemini API; analyst-written custom findings and directory data are never sent. The brief is labelled as AI-generated in the report.

---

## Tests

```bash
go test -v ./...
go vet ./...
```

---

## Contributing

Issues and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) for setup, how to add a check, and commit conventions.

## License

KeylineAD is released under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for attribution and third-party notes.
