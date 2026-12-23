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

---

## Overview

**KeylineAD (`kad`)** audits Active Directory configuration and privilege escalation paths across LDAP/LDAPS, SMB/SYSVOL GPOs, ADCS PKI templates, and raw Security Descriptors (`nTSecurityDescriptor`). Results are saved in a local SQLite database and inspected through an embedded web UI without external services, Neo4j, or login setup.

- **Single binary (`kad`)**: Web UI partials, CSS, JavaScript ES modules, logos, and fonts are embedded directly into the Go binary via `go:embed`.
- **Jumpbox and air-gap friendly**: Run headless from a pentest pivot and forward the local UI port over SSH (`ssh -L 8080:127.0.0.1:8080 user@jumpbox`).
- **Scan history & analyst overrides**: Compare score and Tier-0 path drift across SQLite snapshots, adjust check outcomes/severities, or add custom pentest findings (`POST /api/v1/scans/{id}/findings`).
- **Built-in attack graph & Cypher engine**: Trace shortest paths to Tier-0, rank remediation choke points, run Cypher queries, toggle full-screen BloodHound-style graph exploration, search any AD entity, and copy per-edge Linux/Windows abuse commands and remediation notes directly inside the UI.
- **Remediation simulator**: Preview the score and Tier-0 path impact of fixing chosen findings or the top choke-point edges before touching production (`kad scans simulate`, or **Preview fixes** on the web UI Overview and in each finding; read-only).
- **SharpHound & BloodHound CE support**: Import SharpHound `.zip` / `.json` captures (`kad import`), export BloodHound CE `.zip` archives (`kad scans export -f bloodhound`), or upload directly to a running BloodHound CE instance.
- **Offline HTML & PDF reports**: Export a self-contained interactive HTML dossier or a print-ready A4 vector PDF (cover page, Table of Contents, sequential CRIT-N/HIGH-N/.../LOW-N findings) with zero external requests (`kad scans export -f html|pdf`); PDF rendering needs a Chrome/Chromium binary on `PATH`.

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

## Capabilities

| Component | Details |
| :--- | :--- |
| **Collection & Parsing** | LDAP/LDAPS (password, `--nthash` NTLM pass-the-hash, `--ccache` Kerberos; `--ccache` needs the DC hostname in `-s`), automatic SMB SYSVOL fetch (`--sysvol` overrides with a local copy), optional `--all-acls` DACL collection for multi-hop ACL paths, binary `nTSecurityDescriptor` and DNS `dNSProperty` parsers, CA X.509 certificate metadata, SYSVOL/GPO parsers (`GptTmpl.inf` incl. Restricted Groups, `Registry.pol`, `Groups.xml` `cpassword` and local groups), GPO link scope (`gPLink` disabled/enforced options and link paths on the domain root, OUs and sites, GPO `flags`, Block Inheritance, site DACLs and the DC-to-site map), the ADCS NTAuth store and CA certificate thumbprints, DC protocol probes with `--profile full` (LDAP signing, LDAPS CBT, LDAP null-base RootDSE, SMB signing, SMBv1, Guest/null-session SMB shares, `/certsrv/` `ESC8`, MS-RRP CA/KDC/Schannel/Netlogon/NTDS/Lsa/LanmanServer registry, OS build and UBR on DCs and CA servers, the KDC's `DefaultDomainSupportedEncTypes`/`RC4DefaultDisablementPhase` and armoring policy and the CA's own security descriptor, WSUS TLS, a safe DNS zone transfer probe (one unauthenticated AXFR request per AD-integrated zone, first reply only), and a safe coercion probe that checks MS-EFSR/MS-RPRN/MS-DFSNM/MS-FSRVP/MS-EVEN reachability with empty-body RPC calls the server rejects before the method runs, so no authentication is ever triggered), and optional `--sweep-hosts` sweep of reachable computers for SMB signing, WebClient (WebDAV) service, active sessions, local Admin/RDP/WinRM/DCOM groups, cleartext AutoLogon creds (stored redacted unless `--reveal-secrets`), VNC/SNMP-default-community reachability, and unauthenticated-protocol exposure (FTP anonymous login, Telnet, outdated/weak SSH banners, Redis/MongoDB with no auth) - within the sweep itself, the unauthenticated probes don't need a domain credential (`kad scan` as a whole still does, to reach the sweep step at all; the SMB session/local-group/AutoLogon collection stays gated on one even once there). Every scan also reads, with read-only LDAP: `msDS-ReplAttributeMetaData` for the domain root, AdminSDHolder and sensitive accounts, groups, DCs and GPOs; Group Policy WMI filters and each GPO's `gPCWQLFilter`; the SCCM `System Management` container, sites, management points and WDS PXE service connection points; and `mS-DS-ConsistencyGuid` presence plus the Entra Connect server named in the `MSOL_` account's description. The SMB SYSVOL fetch also reads the NTFS owner and DACL (`READ_CONTROL` only) of the SYSVOL root, Policies, NETLOGON scripts, GPO folders, policy files and GPO scripts. LDAPS is tried first with certificate verification (`--tls-verify=true` by default); TLS verification failures always fail closed, and plaintext LDAP (`389`) fallback for password binds requires `--insecure-ldap`. |
| **Posture Rules & Scoring** | `198`-rule catalog with stable `kad-<area>-<nnn>` IDs covering Authentication, Kerberos, ADCS (`ESC1`-`ESC11` and `ESC13`-`ESC17`, including `StrongCertificateBindingEnforcement`, `CertificateMappingMethods`, and `altSecurityIdentities`), Delegation, GPO/SYSVOL, PAM, Directory hygiene, NTLM coercion and coerce-and-relay exposure, owner implicit rights, Windows Server 2025 dMSA abuse (BadSuccessor, migrated dMSAs, KDS root key readers), SPN/UPN name hygiene (UPN collisions, invisible-Unicode names, possible ghost SPNs), Certighost and CA audit settings, credential roaming data and off-SYSVOL logon scripts, GPOs that apply nowhere, GPO link and path tampering (`gPLink` write on Tier-0 scope, OUned-style foreign or dangling links, GPOddity-style redirected `gPCFileSysPath`, GPO/SYSVOL folder mismatch), DNS zone transfers, DC and CA patch levels (OS build and UBR against a reviewed table of AD-relevant CVEs, in `internal/patchlevel`), end-of-support DCs, CA servers and member computers, cleartext credentials in NETLOGON logon scripts, the KDC's RC4 default (KB5073381) and Kerberos armoring, unauthenticated network-service exposure (FTP/Telnet/SSH/Redis/MongoDB), replication metadata (last AD backup from `dSASignature`, `pwdLastSet` refreshed without a password change, recent changes to sensitive attributes on Tier-0 objects), hybrid identity (SyncJacking writes on synced accounts' source anchor or UPN, control of the Entra Connect connector account or server, Seamless SSO key age from `unicodePwd` metadata), SCCM (writes on `CN=System Management`, site-system takeover by coerce-and-relay, PXE servers), Group Policy WMI filters (writable filters, DC GPOs excluded by their filter), SYSVOL NTFS permissions on GPO files and logon scripts (and RODC write access), and DC event logs given with `--evtx` (NTLMv1/LM logons, unsigned or cleartext LDAP binds and LDAPS without channel binding, KDC-logged RC4 use) (rules needing cloud/DRS/DFSR/topology/WSUS-client data report `NotEvaluable` with the exact reason; 193 of 198 rules are implemented), weighted scoring (`0-100`), easy-win flags, and pentest/remediation notes. GPO-based rules only read GPOs that actually apply (enabled link, computer settings on), DC-scoped GPO rules use the winning GPO per DC, and template ESC rules only fire when a non-Tier-0 principal can enroll in the template and at a publishing CA, with logon-based ESCs also requiring the CA to be in NTAuth. |
| **Attack Graph & Cypher** | Tier-0 shortest-path solver, choke-point ranking, computed edges for owner rights (`Owns`, `OwnsLimitedRights`, `WriteOwnerLimitedRights`, honouring `BlockOwnerImplicitRights` and OWNER RIGHTS ACEs), dMSA abuse (`BadSuccessor`, plus `ReadGMSAPassword` for dMSA password readers) and NTLM coerce-and-relay (`CoerceAndRelayNTLMToSMB`, `ToLDAP`, `ToLDAPS`, `ToADCS`, `ToADCSRPC`, BloodHound CE edge names), GPO-derived `AdminTo`/`CanRDP`/`CanPSRemote`/`ExecuteDCOM` from Restricted Groups and GPP local groups (scoped to the computers each GPO applies to), and `WriteGPLink` on OUs, the domain root and AD sites, Cypher subset engine (`MATCH`, `shortestPath`, variable-length `[*1..N]`, `WHERE` with `AND`/`OR`/`NOT` and `=`, `<>`, `CONTAINS`, `STARTS WITH`, `=~`, `RETURN` including `count()`, `LIMIT`; unsupported syntax returns an error rather than being ignored), 15 preset queries covering ACLs (`GenericAll`, `WriteDacl`, `WriteOwner`, `AddMember`, `AddSelf`, `WriteAltSecurityIdentities`), ADCS (`ESC1`-`ESC4`, `ESC6`-`ESC11`, `ESC13`, `ESC16`, `GoldenCert`), Delegation (`AllowedToDelegate` T2A4D distinction, `AllowedToAct`), GPO links, Kerberoast/AS-REP, shadow credentials, and `--sweep-hosts` sessions, `isOwned` / `isTier0` tagging, entity drill-down API, target-aware Linux/Windows edge abuse command generator, and full-screen interactive canvas (`Tier-0 Flow`, `Organic`, `Radial`). The Tier-0 solver is a triage tool, not exhaustive path enumeration: every edge carries a `likelihood` estimate (0-1, by edge kind; see [Path ranking](#path-ranking)), each starting principal keeps its most likely route at any depth (no hop limit) plus up to 3 alternatives (k-shortest paths), disabled accounts are never starts or hops, every principal's best route is kept, the 250 riskiest (owned first, then most likely, then shortest) are drawn in full with their alternatives, and all of them can be searched in the Paths tab, paged through `GET /api/v1/scans/{id}/paths?q=&offset=&limit=` or downloaded with `GET /api/v1/scans/{id}/export/paths.csv`; a choke point's numbers are measured by removing the edge and solving again: principals cut off from Tier-0, principals left with only less likely routes, and the drop in total exposure. Tier-0 follows BloodHound CE's Tier Zero selectors and their expansion (members of Tier-0 groups, OU ancestors of Tier-0 objects, container ancestors that inherit, GPOs linked to Tier-0 OUs and domain roots, enterprise CA hosts, RODCs, Cert Publishers and the other default selectors; certificate templates stay ordinary nodes because `Enroll` -> template -> `ESCn` -> CA is how kad models ADCS paths), not a stale `adminCount`; unconstrained-delegation hosts are tagged high value and get a `CoerceToTGT` edge to their domain. BloodHound-parity post-processing adds `Contains` from containers and the domain root, the Domain Users / Domain Computers -> Authenticated Users -> Everyone links, `HasSIDHistory`, `CoerceToTGT`, `GoldenCert` (CA host to its domain), `SpoofSIDHistory` (a trust without SID filtering; older scans call it `CrossForestTrust`), `AbuseTGTDelegation` (an inbound cross-forest or external trust with TGT delegation enabled), `ESC9` / `ESC10` / `ESC16` edges (write over an account that can enroll, when the DC registry values read show a weak certificate mapping), and `DCSync` only for principals that hold both `GetChanges` and `GetChangesAll` (through groups; the single rights are drawn but never traversed). SharpHound CE / bloodhound.py `LocalGroups`, `UserRights` (CanRDP needs SeRemoteInteractiveLogonRight), `GPOChanges` and `sessions.json` give `AdminTo` / `CanRDP` / `CanPSRemote` / `ExecuteDCOM` / `HasSession`, and a merged multi-domain export keeps every domain (names, Tier-0 groups, GPO links and trusts per domain). The on-demand `shortestPath` query with an open bound (`[*1..]`) and the shortest-path finder have no depth limit; an explicit bound allows up to 8 hops, and the UI path finder stops after 40 paths, 200k search steps or two seconds. Scores floor to a whole number, stay below 100 while any rule fails, and show as N/A when no rule could be evaluated. |
| **Reporting & Exports** | Standalone single-file HTML report, print-ready A4 vector PDF dossier (cover, TOC, severity-coded findings), JSON export (`kad analyze` accepts either this file back, or a raw `ScanData` object), BloodHound CE `.zip` export, and REST API (`127.0.0.1:8080`). PDF export shells out to a local headless Chrome, Chromium, or (on Windows) Edge binary found on `PATH`. |

---

## Quick Start

### 1. Install or Build

```bash
# Download a prebuilt archive (Linux, macOS, Windows) from GitHub Releases when tagged,
# or install via Go (places `kad` in $GOBIN):
go install github.com/Adarsh-S-R/KeylineAD/cmd/kad@latest

# Or build from source (CGO_ENABLED=0 standalone binary)
git clone https://github.com/Adarsh-S-R/KeylineAD.git
cd KeylineAD
CGO_ENABLED=0 go build -o kad ./cmd/kad
```

### 2. Run an Active Directory Scan

```bash
# Standard scan (LDAP + SYSVOL fetched over SMB), persisted to SQLite + HTML report;
# add --profile full for DC protocol probes, --all-acls for multi-hop ACL paths, --sweep-hosts for live session/AutoLogon telemetry
kad scan -d corp.local -s 10.10.10.10 -u svc_audit -p 'Password!' \
  --db keylinead.db -o corp_report.html

# Pass-the-Hash or Kerberos ccache
kad scan -d corp.local -s 10.10.10.10 -u admin --nthash <nt_hash> --profile full -f bloodhound -o bh_export.zip
kad scan -d corp.local -s dc01.corp.local --ccache /tmp/krb5cc_1000 --profile passive
```

> `--sysvol <path>` uses a local or mounted copy of `SYSVOL\<domain>` instead of the SMB fetch (required for Kerberos-only `--ccache` scans). Only one of `-p`, `--nthash`, `--ccache` may be used.

### 3. Offline Analysis & SharpHound Import

```bash
# Evaluate an offline ScanData JSON snapshot and store in SQLite
kad analyze scandata.json --db keylinead.db -f html -o report.html

# Import SharpHound / BloodHound CE archive for Cypher and path analysis
kad import sharphound.zip --db keylinead.db
# A JSON file that is cut off stops the import; --allow-partial keeps what parsed and says so
kad import sharphound.zip --db keylinead.db --allow-partial
```

### 4. Offline Inputs: AD Explorer Snapshots and DC Event Logs

```bash
# Audit a Sysinternals AD Explorer snapshot (.dat) with no network access;
# add --sysvol with a copy of SYSVOL\<domain> for GPO file checks
kad snapshot corp.dat --db keylinead.db -o snapshot_report.html --save-scandata corp.json

# Add exported DC event logs (Security, System, Directory Service, NTLM/Operational)
# to any scan, analysis or snapshot
kad analyze corp.json --evtx ./dc-logs/ --db keylinead.db
```

`kad snapshot` parses the snapshot (format ported from [ADExplorerSnapshot.py](https://github.com/c3c/ADExplorerSnapshot.py), MIT) into an in-memory directory and runs every LDAP collector against it, so a snapshot is audited by the same code as a live scan. Snapshots have no constructed attributes, wire probes or host sweeps, so replication metadata, DC/CA probe and sweep rules report `NotEvaluable`; AD Explorer also leaves out attributes it could not read (some accounts may lack `userAccountControl`).

`--evtx` reads `.evtx` files (folders are searched recursively) locally (KeylineAD's own BinXML parser) and summarizes 4624 NTLMv1/LM logons (anonymous null sessions excluded), NTLM/Operational 8004, Directory Service 2887/2889/3039 and Kerberos Key Distribution Center 201-209. Rules say when a log they need was not given.

### 5. What-If Remediation

```bash
# Score and Tier-0 path impact of fixing one finding plus the 3 highest-impact choke points
kad scans simulate KL-1234567890 --db keylinead.db --fix <testId> --choke-points 3
```

### 6. Start Web UI & API

```bash
kad ui --db keylinead.db --listen 127.0.0.1:8080
```

No domain to scan yet? On the empty Overview page, **Load sample lab** analyzes a built-in fake `corp.local` dataset so you can explore findings and Tier-0 paths. Almost the same data is in [`examples/corp-local.json`](examples/corp-local.json) for the CLI (the web sample also has an AD site and a collection-coverage record, so the site node and the Overview's *What this scan collected* card have something to show).

Open `http://127.0.0.1:8080` locally or forward over SSH:

```bash
ssh -L 8080:127.0.0.1:8080 user@jumpbox
```

### Path ranking

Reachability alone treats "member of a group with `GenericAll` on Domain Admins" the same as "a session on a server that someone might log on to". KeylineAD weights each edge with a likelihood estimate and ranks routes by the product of their edges:

- **Edge likelihood**: structural edges (`MemberOf`, `Contains`, `GPLink`, `DCSync`) are `1.0`; full-control rights (`GenericAll`, `AddMember`, `ReadGMSAPassword`) about `0.95`; rights that need a second condition score lower (`WriteSPN` `0.65` because the password must crack, `HasSession` `0.55` because the session may be gone and LSASS dumping meets EDR, coerce-and-relay `0.5`-`0.6`, `ReadBitLockerRecovery` `0.35`, `CrossForestTrust` `0.3`). GPO-derived local admin and logon rights are discounted by 15%. The full table is in `internal/graph/likelihood.go`. These are KeylineAD's estimates for ranking, not measured probabilities.
- **Paths**: each principal keeps its most likely route (fewest hops breaks ties) and up to 3 alternative loop-free routes (Yen's k-shortest paths on `-log(likelihood)`), each with its own `likelihood`. Kept paths get a `riskRank` (1 = most likely) and the HTML report lists them in that order.
- **Exposure**: `stats.exposure` sums, over every principal that can reach Tier-0, the likelihood of its best route; `stats.likelyPaths` counts principals whose best route is at least 50% likely. Exposure drops when a fix makes routes harder even if they still exist, so `kad scans simulate` reports it before and after alongside the path count.
- **Choke points**: candidates are ranked by how much likely traffic passes through them, then each is removed and the solver runs again. `pathsCount` is principals cut off, `pathsWeakened` principals left with only less likely routes, and `exposureReduction` the measured drop. An edge that only weakens routes is still listed, after the ones that cut.

---

## CLI Commands

| Command | Purpose |
| :--- | :--- |
| `kad scan` | Connect to a target domain (`passive`, `standard`, or `full`), evaluate rules, build the attack graph, save to SQLite, and export `html`, `pdf`, `json`, `bloodhound`, or `sqlite`. |
| `kad analyze <file.json>` | Evaluate all checks and graph paths on a saved `ScanData` JSON file (`--evtx` adds DC event logs; `kad scan` takes it too). |
| `kad import <bh.zip\|.json>` | Import SharpHound / BloodHound CE output into SQLite for Cypher and path exploration. Files are streamed (up to 1 GiB each, about 500,000 users), a UTF-8 byte-order mark is accepted, and a cut-off or corrupted file stops the import unless `--allow-partial` is given. Scan data and the graph are stored gzip-compressed (built with Go 1.27 or later they are streamed into the compressor), so a 100,000-user import peaks at about 1.8 GB of memory and takes about 34 MB on disk. |
| `kad snapshot <file.dat>` | Audit an AD Explorer snapshot offline (`--sysvol`, `--evtx`, `--save-scandata`, `--db`, `-o`, `-f`). |
| `kad ui` | Start the embedded Web UI and REST API (`--listen 127.0.0.1:8080`). |
| `kad scans list` | List stored SQLite scans with scores, findings, and path counts. |
| `kad scans diff <old> <new>` | Diff score changes, regressions, and resolved attack paths between two scans. |
| `kad scans simulate <scanId>` | Read-only what-if: score, Tier-0 path counts and exposure after `--fix <testId>` and `--choke-points N`. |
| `kad scans export <scanId>` | Export any stored scan to `bloodhound` (`.zip`), `html`, `pdf`, or `json`. |
| `kad report <scan.json>` | Re-render a standalone HTML report from a saved JSON scan. |

Try the CLI without a domain: `kad analyze examples/corp-local.json --db '' -o report.html` analyzes the bundled fake `corp.local` lab (the web UI's sample data) and writes a report. With `--db ''` and no `-o`, `kad analyze` writes `report.html` and always prints the score and Tier-0 path summary.

---

## Project Layout

```text
KeylineAD/
├── cmd/kad/                # CLI entrypoint (scan, analyze, import, ui, scans, report)
├── docs/                   # Screenshots used by this README
├── internal/
│   ├── acl/                # Raw nTSecurityDescriptor parser, rights decoder, SID resolver, owner-rights model
│   ├── adcs/               # Template/CA enrollment and NTAuth logic shared by rules and graph
│   ├── adexplorer/         # AD Explorer snapshot (.dat) reader
│   ├── api/                # net/http REST API + embedded UI router
│   ├── checks/             # Posture evaluation engine, guidance, and rule checks
│   ├── collector/          # LDAP/LDAPS client, SYSVOL/GPO parsers, DC probes
│   ├── config/             # Rule catalog (IDs, weights, severities) and pending-rule reasons
│   ├── evtx/               # Windows event log (.evtx) and BinXML reader
│   ├── gposcope/           # Which GPOs apply where (link options, enforced, Block Inheritance, DC site links, WMI filters)
│   ├── graph/              # Tier-0 attack graph builder, pathfinder, choke points, Cypher engine
│   ├── input/              # SharpHound / BloodHound CE importer
│   ├── model/              # ScanConfig, ScanData, CheckResult, and AD structs
│   ├── relay/              # NTLM coerce-and-relay path conditions
│   ├── output/             # Single-file HTML report, vector PDF exporter (headless Chrome), JSON writer, BloodHound CE exporter
│   ├── simulate/           # Read-only remediation what-if simulator
│   ├── scoring/            # Posture scoring and severity summaries
│   ├── store/              # Pure-Go SQLite storage (scans, findings, overrides, graph)
│   ├── telemetry/          # DC event log summary for the NTLM, LDAP binding and RC4 rules
│   └── ui/                 # Embedded Web UI (HTML partials, CSS, ES modules, fonts)
└── logo/                   # SVG, PNG, and favicon assets
```

---

## Known Limitations

- ADCS checks `ESC6`, `ESC8`, `ESC10`, `ESC11`, and `ESC16` need DC/CA registry (KDC, Schannel, CA Policy/InterfaceFlags) or `/certsrv/` HTTP data; `--profile full` collects this remotely via MS-RRP and HTTP probing, otherwise they report `NotEvaluable` unless supplied via `kad analyze` JSON. Use `--all-acls` alongside `--profile full` so user/computer DACLs (e.g., `ESC14` `altSecurityIdentities`, `AddSelf`, multi-hop ACLs) are also collected.
- Patch-level rules (`kad-cfg-049`, `kad-cfg-050`) need the OS build and UBR that `--profile full` reads over remote registry; they compare them with Microsoft's first fixed build per CVE (see `internal/patchlevel`, table review date in the rule guidance) and cannot see hotpatch-only installs or manual mitigations.
- Coerce-and-relay paths are only as complete as the signals behind them: DC signing and channel binding need `--profile full`, member-host SMB signing, local admins and WebClient need `--sweep-hosts`, and the coercion probe on member hosts needs both. Outgoing-NTLM restrictions are read from GPOs only (not from host registry), and AD site links are not used to pick a computer's GPOs.
- Host edges (`AdminTo`, `HasSession`, `CanRDP`) and workstation SMB signing checks come from `--sweep-hosts` (SRVSVC session enum + SAMR local-group membership + SMB2 negotiate) or a SharpHound import.
- Five rules have no implementation yet (requiring Entra ID cloud APIs, DRS/DFSR RPC replication state, network topology, or WSUS client registry) and always report `NotEvaluable`; the in-app Docs page lists each one with its reason. SYSVOL permission rules need the SMB SYSVOL fetch (a `--sysvol` copy does not keep NTFS ACLs), and event-log rules need `--evtx`.
- NETLOGON logon scripts (`SYSVOL\<domain>\scripts`, rule `kad-cfg-072`) are read with SYSVOL, over SMB or from a `--sysvol` copy that includes the `scripts` folder; the line is stored with the secret masked. Only literal values in places that take a password count (`net use ... /user:`, `schtasks /rp`, PsExec `-p`, `/password:` switches, `ConvertTo-SecureString` from a literal, password variables, passwords written in comments); variables, prompts and switches are skipped, so a credential built at run time is not seen.
- End-of-support rules (`kad-cfg-051` for DCs and CA servers, `kad-cfg-071` for member computers) judge Windows only, from `operatingSystem` and the build in `operatingSystemVersion`; Windows 10/11 use Enterprise/Education dates and paid ESU is noted, not counted as support. Samba DCs answer version queries as Windows 6.1 build 7600, so kad ignores the build on any DC whose `operatingSystem` is not Windows and leaves Windows-only verdicts (support dates, the KDC RC4 default) to the vendor.
- Edge likelihoods are KeylineAD's estimates per edge kind (see [Path ranking](#path-ranking)), not measured probabilities; use them to rank, not to promise.
- WMI filters are evaluated only when they test `Win32_OperatingSystem.ProductType`; any other filter keeps the GPO, as before. Member computers get no site-linked GPOs (their site depends on their IP and the subnet objects); DCs do.
- Replication metadata, hybrid identity, SCCM, WMI filter, SYSVOL permission, snapshot and event-log support are unit-tested against fixtures, the snapshot reader against a public DetectionLab snapshot and the event-log reader against public sample logs. They have not yet been run against a live lab domain.
- Checks are unit-tested against fixtures. Validate results on a lab domain before relying on them.

---

## Responsible Use

Run KeylineAD only against environments you own or are explicitly authorized to assess. Scan output contains sensitive directory data: store `*.db` files, reports, and BloodHound archives securely and never share them unscrubbed.

`kad ui`'s REST API has no authentication and includes destructive operations (delete/clear scans, edit findings) and a BloodHound CE push endpoint that will POST scan data to any caller-supplied URL. It refuses to bind outside loopback by default (set `KEYLINEAD_ALLOW_REMOTE=1` only once you've put it behind your own auth/reverse proxy). To block DNS rebinding, it only answers requests whose `Host` header is `localhost` or a loopback address; on a remote bind it also accepts the listen host (or, for `0.0.0.0`/`::`, the machine's interface addresses and hostname), and `KEYLINEAD_ALLOWED_HOSTS=name1,name2` adds more, such as a reverse proxy's hostname.

The AI executive brief is off unless you ask for it with `--ai-brief` (or `KEYLINEAD_AI_REPORT=1`). It then needs `GEMINI_API_KEY` (from the environment, or a `.env` file in the current working directory only) and sends the domain name, score, finding counts and built-in rule names and severities to Google's Gemini API; analyst-written custom findings and directory data are never sent. The brief is labelled as AI-generated in the report.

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
