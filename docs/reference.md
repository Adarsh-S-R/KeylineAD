# KeylineAD reference

Details behind the [README](../README.md): what is collected, how rules and paths work, and known limits.

- [Collection](#collection)
- [Posture rules](#posture-rules)
- [Attack graph](#attack-graph)
- [Path ranking](#path-ranking)
- [Cypher](#cypher)
- [Reports and exports](#reports-and-exports)
- [Import limits](#import-limits)
- [Known limitations](#known-limitations)

## Collection

**Authentication:** password, `--nthash` (NTLM pass-the-hash), `--ccache` (Kerberos; needs the DC hostname in `-s`), or a client certificate with `--pfx` or `--cert`/`--key` (LDAPS only; the scan stops if the DC does not map the certificate to an account).

**Transport:** LDAPS is tried first with certificate verification (`--tls-verify=true` by default). TLS verification failures always fail closed. Plaintext LDAP (`389`) fallback requires `--insecure-ldap` for every credential type (password, `--nthash`, `--ccache`); a certificate logon never falls back, and only an anonymous scan falls back on its own. The same flag is the only thing that lets the `--profile full` LDAP signing probe send a credential over `389`, see below.

| Source | Enabled by | Collects |
| :--- | :--- | :--- |
| LDAP | every scan | Directory objects, security descriptors, ADCS, GPO links, DNS zones, replication metadata, SCCM, hybrid identity, managed service accounts, shadow principals, authentication policies and silos |
| SYSVOL | `standard` and `full` profiles over SMB (password or `--nthash`), or `--sysvol` for a local copy | GPO settings, logon scripts and, over SMB only, NTFS permissions |
| Full DACLs | `--all-acls` | Object DACLs for multi-hop ACL paths |
| DC and CA probes | `--profile full` | Signing, channel binding, SMB, registry, patch level, WSUS, DNS transfer, coercion, replication and SYSVOL checks |
| Host sweep | `--sweep-hosts` | Sessions, local groups, AutoLogon credentials and exposed services on reachable computers |
| Share search | `--search-shares` | Passwords, hashes and private keys in small text files on the shares of reachable DCs and computers |
| Offline | `kad import`, `kad snapshot`, `--evtx` | SharpHound / BloodHound CE, AD Explorer snapshots, DC event logs |

### LDAP and SYSVOL details

- **Parsers:** binary `nTSecurityDescriptor`, DNS `dNSProperty` and CA X.509 certificate metadata.
- **ADCS:** the NTAuth store and CA certificate thumbprints.
- **GPO scope:** `gPLink` disabled/enforced options and link paths on the domain root, OUs and sites; GPO `flags`; Block Inheritance; site DACLs; the DC-to-site map; WMI filters and each GPO's `gPCWQLFilter`.
- **GPO files:** `GptTmpl.inf` (including Restricted Groups), `Registry.pol`, and `Groups.xml` (`cpassword` and local groups).
- **Replication metadata:** `msDS-ReplAttributeMetaData` for the domain root, AdminSDHolder, and sensitive accounts, groups, DCs and GPOs.
- **Permissions:** the domain root, AdminSDHolder, privileged groups and accounts, OUs, the Users and Computers containers, groups that hold rights, PKI objects, the schema container and 15 of its classes and attributes, the KDS root key containers, and the DFSR settings that replicate SYSVOL. An ordinary user can read these by default.
- **SCCM:** the `System Management` container, sites, management points and WDS PXE service connection points.
- **Hybrid identity:** `mS-DS-ConsistencyGuid` presence, and the Entra Connect server named in the `MSOL_` account's description.
- **SYSVOL permissions:** NTFS owner and DACL (`READ_CONTROL` only) of the SYSVOL root, Policies, NETLOGON scripts, GPO folders, policy files and GPO scripts.
- **Script limits:** up to 5,000 NETLOGON scripts, 6 folder levels deep, and GPO scripts 3 levels deep. When there is more, the scan's notes name the first place that was left out, and a script password rule that found nothing in the rest is NotEvaluable.

### DC and CA probes (`--profile full`)

- **LDAP:** signing, LDAPS channel binding and null-base RootDSE.
- **LDAP signing:** only with `--insecure-ldap`, kad binds to every DC on plain LDAP (`389`) with the scan account's NTLM authentication (password or `--nthash` scans) and no signing; a DC that requires signing refuses it. That authentication crosses the network unencrypted and unsigned, so anyone on the path can relay it or crack it offline. When a DC refuses NTLM binds (Samba, or NTLM disabled), a password scan then tries a simple bind, which sends the password in clear. Without `--insecure-ldap` nothing is sent: kad reads `LDAPServerIntegrity` from each DC's registry (NTDS\Parameters, over remote registry), and where that is not read, from the GPOs that apply to the DC. A DC decided by none of these makes `kad-auth-012` NotEvaluable, never Secure. A `--ccache` or certificate scan never runs this probe.
- **SMB:** signing, SMBv1, and Guest or null-session shares. For each non-default share such a session can open, kad tests write access by creating an empty `.kad-write-probe-<number>` file at the share root and deleting it at once. Where file auditing is on, the create is logged, and the file stays behind if the delete fails, so tell the client before a `--profile full` scan.
- **ADCS:** `/certsrv/` for `ESC8`, and the CA's own security descriptor.
- **Remote registry (MS-RRP):** CA, KDC, Schannel, Netlogon, NTDS, Lsa and LanmanServer settings, plus OS build and UBR on DCs and CA servers.
- **Kerberos:** the KDC's `DefaultDomainSupportedEncTypes`, `RC4DefaultDisablementPhase` and armoring policy.
- **WSUS:** TLS configuration.
- **Replication status:** kad binds to every DC over LDAP with the scan credential (the same transport rules as the first connection) and reads each partition's inbound partners and their last result. A DC that returns no partner although the domain has others is counted as not read. A refused logon stops the binds.
- **SYSVOL health:** each DC's own SYSVOL is read over SMB and the `GPT.INI` version of every GPO compared between DCs. A policy edited moments before the scan can differ briefly.
- **DNS zone transfer:** one unauthenticated AXFR request per AD-integrated zone, reading the first reply only.
- **Coercion surface:** MS-EFSR, MS-RPRN, MS-DFSNM, MS-FSRVP and MS-EVEN reachability. The empty-body RPC calls are rejected before the method runs, so no authentication is ever triggered.

### Host sweep (`--sweep-hosts`)

A host sweep rule says `Secure` only when every DC and every member computer in use answered: enabled, and logged on in the 90 days before the scan (every enabled one when logon times were not collected). Otherwise it names the silent hosts and is `NotEvaluable`; what it did find is still reported.

- **Needs a domain credential:** active sessions, local Admin/RDP/WinRM/DCOM groups, WebClient (WebDAV, read from the `DAV RPC SERVICE` pipe over an authenticated SMB session), and cleartext AutoLogon credentials (stored redacted unless `--reveal-secrets`).
- **Unauthenticated probes:** SMB signing, VNC, SNMP default communities, anonymous FTP, Telnet, outdated or weak SSH banners, and Redis/MongoDB without authentication.

`kad scan` itself still needs a domain credential to reach the sweep step.

The sweep, and `--search-shares`, log on over NTLM with the scan account to every enabled computer's `dNSHostName`. Any domain user can usually create a computer object (MachineAccountQuota) and point its name at a host they control, which then receives that login and can try to crack or relay it. Run these with a low-privilege account made for the purpose, never with a Domain Admin.

### Share search (`--search-shares`)

Off by default, because it opens other people's files: get approval first.

- **What it reads:** text files up to 1 MB on every share the scan account can open, on reachable DCs and enabled computers. SYSVOL, NETLOGON, administrative and drive shares are skipped, and so are Office documents, archives and other binary files.
- **What counts:** a password next to a key or in a connection string, a domain account followed by a password, a hash dump, a private key without a passphrase, or one of these encoded in base64. Placeholders, variables and text about passwords do not.
- **What it stores:** the file, the line number, what kind of secret it is, the account it belongs to and the first character of the secret. The text of the line is never stored, because it can hold a second secret. Passwords are never tried, so they can be out of date.
- **Limits per host:** 5,000 files, 256 MB, 8 folder levels and 10 minutes. A host that reaches one is named in the report, and finding nothing there is `NotEvaluable`, not a pass. The same goes for hosts that could not be reached.
- **Attack paths:** when the file names a domain account, a `PasswordInFile` edge links the scan account to it. Other readers come from the file's NTFS permissions only and are rated less likely and do not lower the score, because the share's own permissions are not checked. Service accounts and the file server's local accounts are left out.
- **Needs:** a password or `--nthash` (not `--ccache`).

### Snapshots and event logs

`kad snapshot` parses the snapshot (format ported from [ADExplorerSnapshot.py](https://github.com/c3c/ADExplorerSnapshot.py), MIT) into an in-memory directory and runs every LDAP collector against it, so a snapshot is audited by the same code as a live scan. Snapshots have no constructed attributes, wire probes or host sweeps, so replication metadata, DC/CA probe and sweep rules report `NotEvaluable`; AD Explorer also leaves out attributes it could not read (some accounts may lack `userAccountControl`).

`--evtx` reads `.evtx` files (folders are searched recursively) locally (KeylineAD's own BinXML parser) and summarizes 4624 NTLMv1/LM logons (anonymous null sessions excluded), NTLM/Operational 8004, Directory Service 2887/2889/3039 and Kerberos Key Distribution Center 201-209. Rules say when a log they need was not given.

## Posture rules

Rules have stable `kad-<area>-<nnn>` IDs, easy-win flags, and pentest and remediation notes.

| Area | Covers |
| :--- | :--- |
| **Authentication and Kerberos** | Roastable accounts, RC4 defaults (KB5073381), Kerberos armoring, SPN/UPN hygiene (UPN collisions, invisible-Unicode names, possible ghost SPNs), credential roaming |
| **ADCS** | `ESC1`-`ESC11` and `ESC13`-`ESC17`, certificate mapping (`StrongCertificateBindingEnforcement`, `CertificateMappingMethods`, `altSecurityIdentities`), Certighost, CA audit settings |
| **Privileged access** | Delegation (constrained delegation to DCs and to hosts that no longer exist included), PAM, owner implicit rights, dMSA abuse (BadSuccessor, migrated dMSAs, KDS root key readers and key containers), who can change the schema and the DFSR settings of SYSVOL, takeover rights of everyone, of single accounts and over groups that hold rights, smart card logon for the built-in Administrator, administrator passwords that never expire, PAM shadow principals, authentication policy and silo coverage of Tier-0 users |
| **Group Policy and SYSVOL** | Link and path tampering, GPOs that apply nowhere, ordinary accounts that may create GPOs, WMI filters, NTFS permissions on GPO files and scripts, RODC write access, off-SYSVOL logon scripts, cleartext credentials in NETLOGON scripts |
| **NTLM and network** | Coercion, coerce-and-relay, DNS zone transfers, exposed FTP/Telnet/SSH/Redis/MongoDB |
| **Patching and lifecycle** | DC and CA builds against a reviewed table of AD-relevant CVEs (`internal/patchlevel`); end-of-support DCs, CA servers and member computers |
| **Directory hygiene** | Last AD backup (`dSASignature`), `pwdLastSet` refreshed without a password change, recent sensitive changes on Tier-0 objects, hidden membership through a changed primary group, inactive computers and DCs, DC accounts without a DC behind them, machine passwords that no longer change |
| **Hybrid identity and SCCM** | SyncJacking, Entra Connect account or server control, sync accounts in privileged groups, Seamless SSO key age, `CN=System Management` writes, site-system takeover, PXE servers |
| **DC event logs** (`--evtx`) | NTLMv1/LM logons, unsigned or cleartext LDAP binds, LDAPS without channel binding, KDC-logged RC4 use |

**Scoring**

- Missing data never counts as a pass: the rule reports `NotEvaluable` with the exact reason.
- Scores round down to a whole number, stay below 100 while any rule fails, and show as N/A when no rule could be evaluated or too little was read (a scan without any users, groups or DCs, an import without any objects).
- The score starts as the weighted share of evaluated rules that pass. It is then multiplied by `0.6` when an account, computer or group outside Tier 0 has a likely route to domain control (estimated at 50% or better, see [Path ranking](#path-ranking)), and by `0.4` when any ordinary user has one, or when it starts at an account open to AS-REP roasting. Reports and the web UI show both numbers and the reason. Scans saved by older versions keep the score they were saved with, and an edited finding is scored the way the scan was; notes do not change the score. When you compare two scans, kad scores the older one again with the newer scan's rule weights and formula, and measures the change from that. The stored score is still shown. If kad cannot tell how the newer scan was scored, it compares the two stored scores and says so.

### How false positives are limited

- GPO-based rules only read GPOs that actually apply (enabled link, computer settings on), and DC-scoped rules use the winning GPO per DC.
- Template ESC rules only fire when a non-Tier-0 principal can enroll in the template and at a publishing CA. Logon-based ESCs also require the CA to be in NTAuth.
- GPO tampering covers `gPLink` writes on Tier-0 scope, OUned-style foreign or dangling links, GPOddity-style redirected `gPCFileSysPath`, and GPO/SYSVOL folder mismatches.
- Hybrid checks look at writes on synced accounts' source anchor or UPN, and read the Seamless SSO key age from `unicodePwd` metadata.
- WMI filter rules cover writable filters and DC GPOs excluded by their own filter.
- Rights over ordinary users, computers and groups are findings in three cases only, one line per holder with counts: the holder is a group that everyone is in (`kad-pam-057`), the target is a group that is sensitive or holds rights itself (`kad-pam-058`), or the holder is a single account (`kad-pam-059`). Other delegations to groups are in the attack graph only. What Windows gives the creator of a computer account, the documented domain join and failover cluster permissions, and the rights of Exchange's own groups and Entra Connect are left out. `kad-pam-057` and `kad-pam-059` are Secure only with `--all-acls`; without it they still report grants on the domain root, OUs and the Users and Computers containers.

## Attack graph

- **Paths:** every principal keeps its most likely route to Tier-0 at any depth. The 250 riskiest (owned first, then most likely, then shortest) are drawn in full with up to 3 alternatives.
- **Search and export:** the **Paths** tab searches all routes. The API pages them at `GET /api/v1/scans/{id}/paths?q=&offset=&limit=` and exports them at `GET /api/v1/scans/{id}/export/paths.csv`.
- **Choke points:** each candidate edge is removed and the graph solved again, measuring principals cut off, principals left with less likely routes, and the drop in exposure.
- **Explorer:** full-screen canvas with `Tier-0 Flow`, `Organic` and `Radial` layouts, `isOwned` / `isTier0` tagging, entity drill-down, and Linux/Windows abuse commands per edge.

The solver is a triage tool, not exhaustive path enumeration. A disabled account is never a start. It is a hop only when the edge into it lets the attacker enable the account again (`GenericAll`, `GenericWrite`, `Owns`, `WriteDacl` or `WriteOwner`). The same holds for a disabled Tier-0 user at the end of a route: resetting its password alone leads nowhere. See [Path ranking](#path-ranking) for how likelihood works.

### Computed edges

| Group | Edges |
| :--- | :--- |
| **Ownership** | `Owns`, `OwnsLimitedRights`, `WriteOwnerLimitedRights` (honouring `BlockOwnerImplicitRights` and OWNER RIGHTS ACEs) |
| **dMSA** | `BadSuccessor`, and `ReadGMSAPassword` for dMSA password readers |
| **Standalone MSA** | `DumpSMSAPassword` from each computer the account is installed on |
| **PAM trust** | `HasShadowPrincipal` from shadow principal members to the group whose SID they receive |
| **Coerce-and-relay** | `CoerceAndRelayNTLMToSMB`, `ToLDAP`, `ToLDAPS`, `ToADCS`, `ToADCSRPC` (BloodHound CE names) |
| **Host access** | `AdminTo`, `CanRDP`, `CanPSRemote`, `ExecuteDCOM`, `HasSession`, `PasswordInFile` |
| **Group Policy** | `WriteGPLink` on OUs, the domain root and AD sites; `GPOAppliesTo` from a GPO to each enabled user or member computer that is protected from its OU's permissions (AdminSDHolder, or a protected DACL) but still gets the GPO |
| **Replication** | `DCSync`, only for principals holding both `GetChanges` and `GetChangesAll`, including through groups. The single rights are drawn but never traversed |
| **ADCS** | `GoldenCert` (CA host to its domain); `ESC4`, `ESC6` and `ESC7` (principal to the CA); `ESC9`, `ESC10` and `ESC16` (write over an account that can enroll, when DC registry values show a weak certificate mapping) |
| **Trusts** | `SpoofSIDHistory` (no SID filtering; `CrossForestTrust` in older scans), `AbuseTGTDelegation` (inbound cross-forest or external trust with TGT delegation enabled) |
| **Structure** | `Contains` from containers and the domain root, `HasSIDHistory`, `CoerceToTGT`, and Domain Users / Domain Computers -> Authenticated Users -> Everyone |

Host access edges come from Restricted Groups and GPP local groups (scoped to the computers each GPO applies to), from `--sweep-hosts`, or from SharpHound CE / bloodhound.py `LocalGroups`, `UserRights`, `GPOChanges` and `sessions.json`. `CanRDP` from SharpHound needs `SeRemoteInteractiveLogonRight`.

### What counts as Tier-0

Tier-0 follows BloodHound CE's Tier Zero selectors and their expansion, not a stale `adminCount`:

- members of Tier-0 groups
- OU ancestors of Tier-0 objects, and container ancestors that inherit. The other objects in such an OU are not Tier-0 for being there, not even in the Domain Controllers OU: they show with their route
- GPOs linked to Tier-0 OUs and domain roots, and GPOs that apply to protected Tier-0 accounts (`GPOAppliesTo`)
- enterprise CA hosts, RODCs (the computers, not the read-only DC groups, which hold no right that leads to Tier-0), Cert Publishers and the other default selectors

An administrator counts in one forest only. No domain is a security boundary inside a forest, so the Domain Admins of a child domain are trusted on the objects of every domain of that forest, as its Enterprise Admins are. The admins of a partner forest are ordinary foreign principals: their rights on this forest's objects are findings and edges, also when a merged import holds both forests, and the other way round. They stay Tier-0 as targets in their own forest.

Certificate templates stay ordinary nodes, because kad models `ESC1`, `ESC2` and `ESC3` as `Enroll` -> template -> `ESCn` -> CA. `ESC13` goes from the template to the linked group. `ESC4` goes straight from the principal that can change the template to the CA. `ESC8` and `ESC11` are relay attacks, so they show as `CoerceAndRelayNTLMToADCS` and `CoerceAndRelayNTLMToADCSRPC` edges to the computer that can be relayed. Unconstrained-delegation hosts are tagged high value and get a `CoerceToTGT` edge to their domain. A merged multi-domain export keeps every domain, with its own names, Tier-0 groups, GPO links and trusts, and rules that judge a domain as a whole (krbtgt age, DCSync rights, number of DCs and similar) run once for each domain.

## Path ranking

Reachability alone treats "member of a group with `GenericAll` on Domain Admins" the same as "a session on a server that someone might log on to". KeylineAD weights each edge with a likelihood estimate and ranks routes by the product of their edges:

- **Edge likelihood**: structural edges (`MemberOf`, `Contains`, `GPLink`, `DCSync`) are `1.0`; full-control rights (`GenericAll`, `AddMember`, `ReadGMSAPassword`) about `0.95`; rights that need a second condition score lower (`WriteSPN` `0.65` because the password must crack, `HasSession` `0.55` because the session may be gone and LSASS dumping meets EDR, coerce-and-relay `0.5`-`0.6`, `ReadBitLockerRecovery` `0.35`, `SpoofSIDHistory` `0.3`). GPO-derived local admin and logon rights are discounted by 15%. The full table is in `internal/graph/likelihood.go`. These are KeylineAD's estimates for ranking, not measured probabilities.
- **Paths**: each principal keeps its most likely route (fewest hops breaks ties) and up to 3 alternative loop-free routes (Yen's k-shortest paths on `-log(likelihood)`), each with its own `likelihood`. Kept paths get a `riskRank` (1 = most likely) and the HTML report lists them in that order.
- **Exposure**: `stats.exposure` sums, over every principal that can reach Tier-0, the likelihood of its best route; `stats.likelyPaths` counts principals whose best route is at least 50% likely. Exposure drops when a fix makes routes harder even if they still exist, so `kad scans simulate` reports it before and after alongside the path count.
- **Choke points**: candidates are ranked by how much likely traffic passes through them, then each is removed and the solver runs again. `pathsCount` is principals cut off, `pathsWeakened` principals left with only less likely routes, and `exposureReduction` the measured drop. An edge that only weakens routes is still listed, after the ones that cut.

## Cypher

```cypher
MATCH p = shortestPath((s {isOwned:true})-[*1..]->(t {isTier0:true})) RETURN p LIMIT 100
```

- **Supported:** `MATCH`, `shortestPath`, variable-length `[*1..N]`, `WHERE` with `AND`/`OR`/`NOT` and `=`, `<>`, `CONTAINS`, `STARTS WITH`, `=~`, `RETURN` including `count()`, and `LIMIT`. Unsupported syntax returns an error rather than being ignored.
- **Quoted values:** write a backslash as `\\` and a quote as `\"`, as in `{name:"NT AUTHORITY\\Authenticated Users"}`. A `=~` pattern is taken as written, so one backslash is enough there.
- **Presets:** 15 queries covering:
  - ACLs: `GenericAll`, `WriteDacl`, `WriteOwner`, `AddMember`, `AddSelf`, `WriteAltSecurityIdentities`
  - ADCS: `ESC1`-`ESC4`, `ESC6`, `ESC7`, `ESC9`, `ESC10`, `ESC13`, `ESC16`, `GoldenCert`, and the relay edges for `ESC8` and `ESC11` (`CoerceAndRelayNTLMToADCS`, `CoerceAndRelayNTLMToADCSRPC`)
  - Delegation: `AllowedToDelegate` (T2A4D distinction) and `AllowedToAct`
  - GPO links, Kerberoast/AS-REP, shadow credentials and `--sweep-hosts` sessions
- **Depth:** `shortestPath` with an open bound (`[*1..]`) searches as deep as real paths go; an explicit bound allows up to 8 hops. The UI path finder has no depth limit for shortest paths. Listing all paths goes up to 8 hops and stops after 40 paths, 200k search steps or two seconds.
- **Limits:** a query without `LIMIT` returns 120 rows, and none returns more than 500; a note says when rows were cut. A query over relationships stops after 5 seconds or 5 million edges looked at. It then returns the rows found so far, with a note that they are only part of the result. A count is partial too in that case. Each start is followed to at most 15,000 objects, and `count()` stops at 100,000; the note says so when either limit was reached.
- **Tier-0 searches:** a directed pattern with no relationship types that ends on `{isTier0:true}` or `{highvalue:true}` follows attack edges only, like the path count, so `GetChanges` alone or `CreateChild` is no route. It starts from enabled users, computers, groups and gMSAs. To start from something else, say so with a label, a property or `WHERE`, for example `(s:OU)` or `(s {name:"WebServer"})`. To see every edge, list the relationship types or write `WHERE t.isTier0 = true`.

## Reports and exports

| Format | Notes |
| :--- | :--- |
| **HTML** | Standalone single-file report with everything: scores by area, fix plan, attack paths hop by hop, every finding, plus the checks that were OK or could not be made, with its objects, commands and evidence, and the environment. Searchable; works offline |
| **PDF** | A4 report to hand over: cover, summary, scores by area, routes to domain control, and every finding listed and explained. Needs local Chrome, Chromium or (on Windows) Edge on `PATH` |
| **Branding** | `--company`, `--client` and `--logo <png or jpeg>` put your name, the client and your logo on HTML and PDF reports (also with `kad ui`) |
| **JSON** | Full scan result. `kad analyze` accepts this file back, or a raw `ScanData` object |
| **CSV** | Every stored Tier-0 route, from the web UI or API |
| **BloodHound CE** | `.zip` archive for import into BloodHound CE. A merged multi-domain scan keeps one domain record per domain, and each object its own domain |
| **REST API** | Served by `kad ui` on `127.0.0.1:8080` |

## Import limits

`kad import` streams files, up to 1 GiB each (about 500,000 users), and accepts a UTF-8 byte-order mark. The web UI and the API take uploads up to 128 MB; import bigger files with `kad import`. An archive with more than 64 MiB of JSON that compresses more than 200:1 is refused as a zip bomb (`KEYLINEAD_IMPORT_MAX_RATIO=0` skips the check; real exports stay below about 130:1). A cut-off or corrupted file stops the import unless `--allow-partial` is given. A 100,000-user import peaks at about 1.8 GB of memory and takes about 34 MB on disk, because scan data and the graph are stored gzip-compressed (streamed into the compressor when built with Go 1.27 or later).

> Databases written by v0.3.0 or later cannot be read by older versions. Older databases still open normally. A scan deleted with v0.5.0 or older leaves readable text in the file; the next delete with a newer version cleans it up.

## Known limitations

### Needs extra collection

- ADCS checks `ESC6`, `ESC8`, `ESC10`, `ESC11`, and `ESC16` need DC/CA registry (KDC, Schannel, CA Policy/InterfaceFlags) or `/certsrv/` HTTP data; `--profile full` collects this remotely via MS-RRP and HTTP probing, otherwise they report `NotEvaluable` unless supplied via `kad analyze` JSON. Use `--all-acls` alongside `--profile full` so user/computer DACLs (e.g., `ESC14` `altSecurityIdentities`, `AddSelf`, multi-hop ACLs) are also collected.
- Patch-level rules (`kad-cfg-049`, `kad-cfg-050`) need the OS build and UBR that `--profile full` reads over remote registry; they compare them with Microsoft's first fixed build per CVE (see `internal/patchlevel`, table review date in the rule guidance) and cannot see hotpatch-only installs or manual mitigations.
- Coerce-and-relay paths are only as complete as the signals behind them: DC signing and channel binding need `--profile full`, member-host SMB signing, local admins and WebClient need `--sweep-hosts`, and the coercion probe on member hosts needs both. Outgoing-NTLM restrictions are read from GPOs only (not from host registry), and AD site links are not used to pick a computer's GPOs.
- Host edges (`AdminTo`, `HasSession`, `CanRDP`) and workstation SMB signing checks come from `--sweep-hosts` (SRVSVC session enum + SAMR local-group membership + SMB2 negotiate) or a SharpHound import.
- One rule has no implementation: `kad-auth-023` needs Entra ID Conditional Access data from a cloud API. It always reports `NotEvaluable`. `kad-dir-024` needs `--dmz-sites`, because AD does not record which sites are a DMZ, and `kad-cfg-026` can report certificate pinning turned off but never proves it enforced. SYSVOL permission rules need the SMB SYSVOL fetch (a `--sysvol` copy does not keep NTFS ACLs), and event-log rules need `--evtx`.

### How data is interpreted

- NETLOGON logon scripts (`SYSVOL\<domain>\scripts`, rule `kad-cfg-072`) are read with SYSVOL, over SMB or from a `--sysvol` copy that includes the `scripts` folder; the file, line number and first character of the secret are stored, never the line. Only literal values in places that take a password count (`net use ... /user:`, `schtasks /rp`, PsExec `-p`, `/password:` switches, `ConvertTo-SecureString` from a literal, password variables, passwords written in comments); variables, prompts and switches are skipped, so a credential built at run time is not seen.
- End-of-support rules (`kad-cfg-051` for DCs and CA servers, `kad-cfg-071` for member computers) judge Windows only, from `operatingSystem` and the build in `operatingSystemVersion`; Windows 10/11 use Enterprise/Education dates and paid ESU is noted, not counted as support. Samba DCs answer version queries as Windows 6.1 build 7600, so kad ignores the build on any DC whose `operatingSystem` is not Windows and leaves Windows-only verdicts (support dates, the KDC RC4 default) to the vendor.
- Policy rules for domain controllers (`kad-auth-013`, `kad-auth-015`, `kad-cfg-006`, `kad-cfg-029`, `kad-cfg-074`, `kad-cfg-075`, `kad-cfg-079`, the audit rules) take the GPO that wins on each DC, from `GptTmpl.inf`, `Registry.pol` and `audit.csv`; a value read from the DC's registry beats it. A policy that was not applied yet, or a setting changed by hand on a DC whose registry was not read, is not seen. The Windows defaults are not applied to DCs that are not Windows.
- A hardened domain may hide `userAccountControl` and `pwdLastSet` from ordinary users. Rules that rest on them then judge the accounts that are visible and are `NotEvaluable`, with the number of hidden accounts, when they find nothing there.
- Edge likelihoods are KeylineAD's estimates per edge kind (see [Path ranking](#path-ranking)), not measured probabilities; use them to rank, not to promise.
- WMI filters are evaluated only when they test `Win32_OperatingSystem.ProductType`; any other filter keeps the GPO, as before. Member computers get no site-linked GPOs (their site depends on their IP and the subnet objects); DCs do.

### Test coverage

- Replication metadata, hybrid identity, SCCM, WMI filter, SYSVOL permission, snapshot and event-log support are unit-tested against fixtures, the snapshot reader against a public DetectionLab snapshot and the event-log reader against public sample logs. They have not yet been run against a live lab domain.
- Checks are unit-tested against fixtures. Validate results on a lab domain before relying on them.
- `kad kerberoast` was checked against an MIT Kerberos KDC (RC4, AES128 and AES256 hashes crack in hashcat) but has not been run against a live Active Directory KDC. For an AES ticket requested with `--spn`, pass `--account <sAMAccountName>`; `--scan-id` fills it in.
- Certificate logon is tested against a local TLS server, not yet against a live DC.
