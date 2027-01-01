package input

import (
	"archive/zip"
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/adcs"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

const (
	// The caps only stop zip bombs: entries are decoded as streams, so a big users.json does
	// not need a big buffer. 1 GiB holds about 500,000 SharpHound user records.
	maxBHTotalBytes = 6 << 30 // 6 GiB aggregate uncompressed cap across the whole archive
	maxBHEntries    = 20000   // refuse an archive with an implausible number of JSON entries
)

// maxBHFileBytes is the uncompressed cap per archive entry (1 GiB). A variable so tests can
// lower it.
var maxBHFileBytes int64 = 1 << 30

// The byte caps above do not bound memory: every record is held as a raw node, then copied into
// the scan data, the graph and the checks, so a few MB of zip holding millions of tiny records
// can use many GB. Two more limits close that:
//
//   - maxBHRecords caps the records of one import (all files together). A 100,000-user
//     SharpHound export holds about 210,000; the cap leaves room for forests about five times
//     that, which would need tens of GB of memory anyway.
//     KEYLINEAD_IMPORT_MAX_RECORDS overrides it (0 = no cap).
//   - Files that compress more than maxBHRatio to one ("dense" ones) may hold maxDenseBytes and
//     maxDenseRecords in one archive, all together. Compression alone proves nothing: records with
//     the same permissions repeat almost in full, and a regular domain comes close to 130:1.
//     Deflate gets little further with data where every record has its own SID, though (a repeat of
//     at most 258 bytes costs about 2), so a big file far above that is made to exhaust memory. At
//     these limits the worst one takes about 2.5 GB, as much as maxBHRecords allows anyway.
//     archive/zip enforces the declared size, so the check is made from the header, before anything
//     is inflated. KEYLINEAD_IMPORT_MAX_RATIO overrides the ratio (0 = no check).
var (
	maxBHRecords    int64 = 1_000_000
	maxBHRatio      int64 = 200
	maxDenseBytes   int64 = 64 << 20
	maxDenseRecords int64 = 250_000
)

// bhLimit reads a limit from the environment, falling back to def when unset or invalid.
func bhLimit(env string, def int64) int64 {
	if v, ok := os.LookupEnv(env); ok {
		if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil && n >= 0 {
			return n
		}
	}
	return def
}

// bhRecordBudget counts the records of one import against maxBHRecords.
type bhRecordBudget struct {
	n, max int64
	dense  bool // max is maxDenseRecords, because of how far a file compresses
}

const denseHint = "real BloodHound data compresses about 10-130:1, so this looks like a zip bomb and the import was refused. If the archive is genuine, set KEYLINEAD_IMPORT_MAX_RATIO=0 to skip this check"

func (b *bhRecordBudget) take() error {
	b.n++
	if b.max > 0 && b.n > b.max && b.dense {
		return &bhCapError{fmt.Sprintf("the archive holds more than %d records in files that inflate more than %d:1; %s", b.max, maxBHRatio, denseHint)}
	}
	if b.max > 0 && b.n > b.max {
		return &bhCapError{fmt.Sprintf("the export holds more than %d records, refusing to import (a crafted or corrupt archive can exhaust memory this way). If this is a real export of a very large forest, raise the limit with KEYLINEAD_IMPORT_MAX_RECORDS=<records>", b.max)}
	}
	return nil
}

// bhUAC returns the userAccountControl bits an object's properties carry: the raw
// useraccountcontrol value newer SharpHound writes, plus the flag properties named in flags
// (encryptedtextpwdallowed 0x80, usedeskeyonly 0x200000, passwordnotreqd 0x20) when they are true. read is false when
// the record carries none of them, as older SharpHound, bloodhound.py and kad's own export do; a
// useraccountcontrol of 0 is not a read (SharpHound writes 0 for a computer it could not read).
func bhUAC(p map[string]any, flags ...string) (uac int64, read bool) {
	if n := propInt(p, "useraccountcontrol"); n > 0 {
		uac, read = int64(n), true
	}
	bits := map[string]int64{"encryptedtextpwdallowed": 0x80, "usedeskeyonly": 0x200000, "passwordnotreqd": 0x20}
	for _, f := range flags {
		if v, ok := p[f].(bool); ok {
			read = true
			if v {
				uac |= bits[f]
			}
		}
	}
	return uac, read
}

// bhUACCount counts the domain accounts of one file and how many carry their userAccountControl.
type bhUACCount struct{ accounts, read int }

// add counts one record. SharpHound also lists well-known principals (NETWORK SERVICE, IUSR) with
// a name and nothing else; those are no accounts of the domain and have no userAccountControl.
func (c *bhUACCount) add(oid string, read bool) {
	if bhSharedSID(oid) {
		return
	}
	c.accounts++
	if read {
		c.read++
	}
}

// complete reports whether every account's userAccountControl was read.
func (c bhUACCount) complete() bool { return c.read > 0 && c.read == c.accounts }

// bhEncTypes reads msDS-SupportedEncryptionTypes from the supportedencryptiontypes property
// newer SharpHound writes: a list of names ("RC4-HMAC-MD5", "AES256-CTS-HMAC-SHA1-96", "Not
// defined" for 0), or null when the attribute is not set. A number is taken as the mask.
func bhEncTypes(p map[string]any) (mask int, set bool) {
	switch v := p["supportedencryptiontypes"].(type) {
	case float64:
		return int(v), true
	case []any:
		bits := map[string]int{"DES-CBC-CRC": 0x1, "DES-CBC-MD5": 0x2, "RC4-HMAC-MD5": 0x4,
			"AES128-CTS-HMAC-SHA1-96": 0x8, "AES256-CTS-HMAC-SHA1-96": 0x10}
		for _, item := range v {
			s, _ := item.(string)
			s = strings.ToUpper(strings.TrimSpace(s))
			if b, ok := bits[s]; ok {
				mask |= b
			} else if s != "NOT DEFINED" {
				return 0, false // a name this table does not know: do not guess the mask
			}
		}
		return mask, true
	}
	return 0, false
}

// bhRegValue is one registry value SharpHound read on a host.
type bhRegValue struct {
	Value     *int `json:"Value"`
	Collected bool `json:"Collected"`
}

type bhRawACE struct {
	PrincipalSID  string `json:"PrincipalSID"`
	PrincipalType string `json:"PrincipalType"`
	RightName     string `json:"RightName"`
	IsInherited   bool   `json:"IsInherited"`
}

type bhPrincipalRef struct {
	ObjectIdentifier string `json:"ObjectIdentifier"`
	ObjectType       string `json:"ObjectType"`
}

type bhLocalGroup struct {
	ObjectIdentifier string           `json:"ObjectIdentifier"`
	Name             string           `json:"Name"`
	Collected        bool             `json:"Collected"`
	Results          []bhPrincipalRef `json:"Results"`
}

type bhGPOChanges struct {
	LocalAdmins        []bhPrincipalRef `json:"LocalAdmins"`
	RemoteDesktopUsers []bhPrincipalRef `json:"RemoteDesktopUsers"`
	DcomUsers          []bhPrincipalRef `json:"DcomUsers"`
	PSRemoteUsers      []bhPrincipalRef `json:"PSRemoteUsers"`
	AffectedComputers  []bhPrincipalRef `json:"AffectedComputers"`
}

type bhUserRight struct {
	Privilege string           `json:"Privilege"`
	Collected bool             `json:"Collected"`
	Results   []bhPrincipalRef `json:"Results"`
}

type bhSessionRef struct {
	UserSID     string `json:"UserSID"`
	ComputerSID string `json:"ComputerSID"`
}

// bhList parses either a BloodHound CE `{ "Collected": true, "Results": [...] }` wrapper
// or a legacy flat `[...]` JSON array.
type bhList[T any] struct {
	Items []T
	// Collected is the wrapper's Collected flag; a legacy flat array counts as collected.
	Collected bool
}

func (l *bhList[T]) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	if strings.HasPrefix(trimmed, "[") {
		l.Collected = true
		return json.Unmarshal(data, &l.Items)
	}
	var wrapped struct {
		Results   []T  `json:"Results"`
		Collected bool `json:"Collected"`
	}
	if err := json.Unmarshal(data, &wrapped); err != nil {
		return err
	}
	l.Items = wrapped.Results
	l.Collected = wrapped.Collected
	return nil
}

// bhSIDRefList accepts BloodHound's two HasSIDHistory shapes: a plain SID-string array (common
// in SharpHound/third-party exports) or an array of {ObjectIdentifier,ObjectType} objects. A
// single record in a fixed-typed []bhPrincipalRef would fail json.Unmarshal for the whole
// surrounding array, silently dropping every other record in the file with it.
type bhSIDRefList []string

func (l *bhSIDRefList) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	var asStrings []string
	if err := json.Unmarshal(data, &asStrings); err == nil {
		*l = asStrings
		return nil
	}
	var asRefs []bhPrincipalRef
	if err := json.Unmarshal(data, &asRefs); err != nil {
		return err
	}
	out := make([]string, 0, len(asRefs))
	for _, r := range asRefs {
		out = append(out, r.ObjectIdentifier)
	}
	*l = out
	return nil
}

// bhEnumText holds a field that one collector writes as a name and another as the enum's number
// (TrustDirection, TrustType). A number is kept as its decimal text, so one record of the other
// form never fails to decode and drop the record it sits in.
type bhEnumText string

func (e *bhEnumText) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*e = ""
		return nil
	}
	if strings.HasPrefix(trimmed, `"`) {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		*e = bhEnumText(s)
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(data, &n); err != nil {
		return err
	}
	*e = bhEnumText(n.String())
	return nil
}

type bhRawNode struct {
	ObjectIdentifier string           `json:"ObjectIdentifier"`
	Properties       map[string]any   `json:"Properties"`
	Members          []bhPrincipalRef `json:"Members"`
	PrimaryGroupSID  string           `json:"PrimaryGroupSID"`
	Links            []struct {
		GUID       string `json:"GUID"`
		IsEnforced bool   `json:"IsEnforced"`
	} `json:"Links"`
	Trusts []struct {
		TargetDomainSID     string `json:"TargetDomainSid"`
		TargetDomainName    string `json:"TargetDomainName"`
		IsTransitive        bool   `json:"IsTransitive"`
		SidFilteringEnabled bool   `json:"SidFilteringEnabled"`
		// TGTDelegationEnabled (SharpHound CE v6+) is TRUST_ATTRIBUTE_CROSS_ORGANIZATION_ENABLE_
		// TGT_DELEGATION (0x800) on our side of a cross-forest or external trust.
		TGTDelegationEnabled *bool `json:"TGTDelegationEnabled"`
		// SharpHound and bloodhound.py's CE branch write these as names ("Bidirectional",
		// "External"); legacy bloodhound.py writes the enum numbers.
		TrustDirection bhEnumText `json:"TrustDirection"`
		TrustType      bhEnumText `json:"TrustType"`
	} `json:"Trusts"`
	AllowedToDelegate    []bhPrincipalRef       `json:"AllowedToDelegate"`
	AllowedToAct         []bhPrincipalRef       `json:"AllowedToAct"`
	HasSIDHistory        bhSIDRefList           `json:"HasSIDHistory"`
	DumpSMSAPassword     []bhPrincipalRef       `json:"DumpSMSAPassword"`
	EnabledCertTemplates *[]bhPrincipalRef      `json:"EnabledCertTemplates"`
	Sessions             bhList[bhSessionRef]   `json:"Sessions"`
	PrivilegedSessions   bhList[bhSessionRef]   `json:"PrivilegedSessions"`
	RegistrySessions     bhList[bhSessionRef]   `json:"RegistrySessions"`
	LocalAdmins          bhList[bhPrincipalRef] `json:"LocalAdmins"`
	RemoteDesktopUsers   bhList[bhPrincipalRef] `json:"RemoteDesktopUsers"`
	PSRemoteUsers        bhList[bhPrincipalRef] `json:"PSRemoteUsers"`
	DcomUsers            bhList[bhPrincipalRef] `json:"DcomUsers"`
	Aces                 []bhRawACE             `json:"Aces"`
	// LocalGroups / UserRights are SharpHound CE v5+ and bloodhound.py's host data: the members
	// of each local group (Administrators -544, Remote Desktop Users -555, Distributed COM Users
	// -562, Remote Management Users -580) and the user rights assignments read over LSA.
	LocalGroups []bhLocalGroup `json:"LocalGroups"`
	// GPOChanges is SharpHound's resolution of the local groups the GPOs linked to an OU or a
	// domain set on the computers under it.
	GPOChanges *bhGPOChanges `json:"GPOChanges"`
	// GroupLink is an issuance policy's msDS-OIDToGroupLink target (issuancepolicies.json).
	GroupLink *bhPrincipalRef `json:"GroupLink"`
	// ComputerSID / UserSID are the fields of a record in a separate sessions.json file.
	ComputerSID    string        `json:"ComputerSID"`
	UserSID        string        `json:"UserSID"`
	UserRights     []bhUserRight `json:"UserRights"`
	IsACLProtected *bool         `json:"IsACLProtected"`
	// DCRegistryData is SharpHound's read of a DC's certificate-mapping registry values (Value
	// -1 means the value is not set).
	DCRegistryData *bhDCRegistryData `json:"DCRegistryData"`
	// CARegistryData is SharpHound's read of the CA's registry: its own security descriptor
	// (ManageCA / ManageCertificates / Enroll) and the EDITF_ATTRIBUTESUBJECTALTNAME2 flag.
	CARegistryData *bhCARegistryData `json:"CARegistryData"`
}

// bhDCRegistryData is SharpHound's read of a DC's certificate-mapping registry values.
type bhDCRegistryData struct {
	CertificateMappingMethods *bhRegValue `json:"CertificateMappingMethods"`
	StrongCertBinding         *bhRegValue `json:"StrongCertificateBindingEnforcement"`
}

// bhCARegistryData is SharpHound's read of a CA's registry.
type bhCARegistryData struct {
	CASecurity struct {
		Data      []bhRawACE `json:"Data"`
		Collected bool       `json:"Collected"`
	} `json:"CASecurity"`
	IsUserSpecifiesSanEnabled struct {
		Value     bool `json:"Value"`
		Collected bool `json:"Collected"`
	} `json:"IsUserSpecifiesSanEnabled"`
}

// ImportOptions tunes how strict an import is.
type ImportOptions struct {
	// AllowPartial imports what parsed when a JSON file in the archive is cut off or
	// corrupted, instead of failing. The broken file is named in the scan's coverage notes and
	// in Warnings, and the records read before the break are kept.
	AllowPartial bool
}

// ImportBloodHoundZip parses a SharpHound / BloodHound CE .zip archive into ScanData. A JSON
// file that is cut off or corrupted fails the import with an error that names the file.
func ImportBloodHoundZip(r io.ReaderAt, size int64) (*model.ScanData, error) {
	return ImportBloodHoundZipWith(r, size, ImportOptions{})
}

// ImportBloodHoundZipWith is ImportBloodHoundZip with options.
func ImportBloodHoundZipWith(r io.ReaderAt, size int64, opt ImportOptions) (*model.ScanData, error) {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return nil, fmt.Errorf("open bloodhound zip: %w", err)
	}

	acc := newBHAccumulator(opt)
	maxRatio := bhLimit("KEYLINEAD_IMPORT_MAX_RATIO", maxBHRatio)
	isData := func(f *zip.File) bool {
		return !f.FileInfo().IsDir() && strings.HasSuffix(strings.ToLower(f.Name), ".json") && !macOSResourceFork(f.Name)
	}
	dense := func(f *zip.File) bool {
		return maxRatio > 0 && f.UncompressedSize64/uint64(maxRatio) > f.CompressedSize64
	}
	// The dense files are added up from the headers before any of them is decoded, so that a bomb
	// split into many files gets no further than one large one.
	var denseBytes uint64
	for _, f := range zr.File {
		if !isData(f) || !dense(f) {
			continue
		}
		if denseBytes += f.UncompressedSize64; denseBytes > uint64(maxDenseBytes) || denseBytes < f.UncompressedSize64 {
			return nil, fmt.Errorf("%s inflates %d:1 (%d MiB from %d KiB); %s",
				f.Name, f.UncompressedSize64/max(f.CompressedSize64, 1), f.UncompressedSize64>>20, f.CompressedSize64>>10, denseHint)
		}
	}
	var totalBytes int64
	entryCount := 0
	for _, f := range zr.File {
		if !isData(f) {
			continue
		}
		entryCount++
		if entryCount > maxBHEntries {
			return nil, fmt.Errorf("archive has more than %d JSON entries, refusing to import (possible resource-exhaustion attempt)", maxBHEntries)
		}
		if dense(f) {
			if b := acc.budget; b.max == 0 || b.max > maxDenseRecords {
				b.max, b.dense = maxDenseRecords, true
			}
		}
		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("open %s: %w", f.Name, err)
		}
		// Each entry is decoded as a stream, so a large users.json never sits in memory as one
		// byte slice. The caps still stop a zip bomb: they fail loudly instead of truncating.
		cr := &bhCappedReader{r: rc, name: f.Name, limit: maxBHFileBytes, total: &totalBytes}
		err = acc.addStream(cr, f.Name)
		_ = rc.Close()
		if err != nil {
			return nil, err
		}
	}
	return acc.finish()
}

// macOSResourceFork reports the AppleDouble files macOS adds when it zips a folder
// (__MACOSX/... and ._name): binary resource forks, never BloodHound data.
func macOSResourceFork(name string) bool {
	name = strings.ReplaceAll(name, "\\", "/")
	for _, part := range strings.Split(name, "/") {
		if part == "__MACOSX" {
			return true
		}
	}
	return strings.HasPrefix(path.Base(name), "._")
}

// sortSourceFiles keeps the recorded per-file stats in a stable order so two imports of the
// same archive produce byte-identical scan data.
func sortSourceFiles(sf []model.SourceFile) {
	sort.Slice(sf, func(i, j int) bool { return sf[i].Name < sf[j].Name })
}

// ImportBloodHoundJSON parses either a single BloodHound CE JSON file or a KeylineAD multi-file JSON map.
func ImportBloodHoundJSON(raw []byte) (*model.ScanData, error) {
	return ImportBloodHoundJSONWith(raw, ImportOptions{})
}

// ImportBloodHoundJSONWith is ImportBloodHoundJSON with options.
func ImportBloodHoundJSONWith(raw []byte, opt ImportOptions) (*model.ScanData, error) {
	acc := newBHAccumulator(opt)
	acc.loose = true
	if err := acc.addStream(bytes.NewReader(raw), ""); err != nil {
		return nil, err
	}
	if len(acc.buckets) == 0 && len(acc.sourceFiles) == 0 {
		if acc.sawEnvelope {
			return nil, fmt.Errorf("unrecognized BloodHound JSON record shape")
		}
		return nil, fmt.Errorf("unrecognized BloodHound JSON format")
	}
	return acc.finish()
}

// bhAccumulator collects the parsed records of every JSON file of one import.
type bhAccumulator struct {
	opt         ImportOptions
	loose       bool // a single loose JSON file, not a zip entry
	buckets     map[string][]bhRawNode
	parseIssues []string
	warnings    []string
	sourceFiles []model.SourceFile
	sawEnvelope bool
	budget      *bhRecordBudget
	// domainSkipped is set when a domain record was dropped (and already warned about).
	domainSkipped bool
	stopped       bool // the file being read is broken, and nothing more can be read from it
}

func newBHAccumulator(opt ImportOptions) *bhAccumulator {
	return &bhAccumulator{opt: opt, buckets: map[string][]bhRawNode{},
		budget: &bhRecordBudget{max: bhLimit("KEYLINEAD_IMPORT_MAX_RECORDS", maxBHRecords)}}
}

func (a *bhAccumulator) finish() (*model.ScanData, error) {
	if len(a.buckets["domains"]) == 0 && !a.domainSkipped {
		a.warnings = append(a.warnings, "no domain object in the export (domains.json missing or empty): the domain ACL (DCSync rights), trusts, MachineAccountQuota and functional level were not collected, so findings that depend on them are missing")
	}
	if n := dedupeBHBuckets(a.buckets); n > 0 {
		a.warnings = append(a.warnings, fmt.Sprintf("%d duplicate object(s) merged: the same object appeared more than once in the export (for example a session collection zipped with the main one); the copies of each were merged into one record", n))
	}
	data, err := hydrateScanData(a.buckets)
	if err == nil && data != nil && data.Coverage != nil {
		data.Coverage.Notes = append(data.Coverage.Notes, a.warnings...)
		data.Coverage.ImportWarnings = append(data.Coverage.ImportWarnings, a.warnings...)
		data.Coverage.Notes = append(data.Coverage.Notes, a.parseIssues...)
		sortSourceFiles(a.sourceFiles)
		data.Coverage.SourceFiles = a.sourceFiles
	}
	return data, err
}

// dedupeBHBuckets keeps one record per object (one ObjectIdentifier in each bucket), merging the
// copies with mergeBHNodes so a poorer copy (a session-loop computers.json holds only a name and
// the sessions) cannot replace the full record. The merged record takes the place of the first
// copy. Records without an ObjectIdentifier (sessions) are kept as they are. A SID outside the
// domain SID space (BUILTIN S-1-5-32-..., well-known SIDs) is the same in every domain, so the
// record's domain (bhSharedSIDDomain) is part of its key and a merged forest export keeps each
// domain's copy. It returns the number of records merged away.
func dedupeBHBuckets(buckets map[string][]bhRawNode) int {
	dropped := 0
	for kind, items := range buckets {
		key := func(n bhRawNode) string {
			oid := strings.ToUpper(strings.TrimSpace(n.ObjectIdentifier))
			if oid == "" {
				return ""
			}
			if bhSharedSID(oid) {
				return bhNormSID(oid) + "|" + bhSharedSIDDomain(oid, n.Properties)
			}
			return oid
		}
		copies := make(map[string][]int, len(items))
		repeated := false
		for i, n := range items {
			if k := key(n); k != "" {
				copies[k] = append(copies[k], i)
				repeated = repeated || len(copies[k]) > 1
			}
		}
		if !repeated {
			continue
		}
		kept := items[:0]
		for i, n := range items {
			k := key(n)
			if k == "" {
				kept = append(kept, n)
				continue
			}
			idx := copies[k]
			if idx[0] != i {
				dropped++
				continue
			}
			if len(idx) > 1 {
				group := make([]bhRawNode, len(idx))
				for j, at := range idx {
					group[j] = items[at]
				}
				n = mergeBHNodes(group)
			}
			kept = append(kept, n)
		}
		clear(items[len(kept):]) // let the dropped records be collected
		buckets[kind] = kept
	}
	return dropped
}

// bhSharedSID reports an ObjectIdentifier outside the domain SID space (BUILTIN S-1-5-32-...,
// well-known SIDs), with or without the "DOMAIN.FQDN-" prefix.
func bhSharedSID(oid string) bool {
	sid := bhNormSID(oid)
	return strings.HasPrefix(sid, "S-1-") && !strings.HasPrefix(sid, "S-1-5-21-")
}

// bhSharedSIDDomain names the domain a record with a shared SID belongs to, in upper case: the
// prefix of its id, else its domain property, its DN or the domain part of its name. Empty when
// the record names none.
func bhSharedSIDDomain(oid string, props map[string]any) string {
	dom := strings.TrimSuffix(strings.TrimSuffix(oid, bhNormSID(oid)), "-")
	if dom == "" {
		dom = propStr(props, "domain")
	}
	if dom == "" {
		dom = dnToFQDN(propStr(props, "distinguishedname"))
	}
	if dom == "" {
		_, dom, _ = strings.Cut(propStr(props, "name"), "@")
	}
	return strings.ToUpper(dom)
}

// mergeBHNodes merges the copies of one object into one record. The richest copy (the most
// non-empty properties and ACEs; the later one on a tie) is the base, and its values win when two
// copies disagree. The other copies fill in what the base lacks: missing or empty properties, empty
// lists (ACEs with their inheritance flag, members, links, trusts, delegation), host collections it
// did not collect or holds fewer results for, and registry values it did not read. Sessions are
// observations, so every copy's sessions are kept.
func mergeBHNodes(copies []bhRawNode) bhRawNode {
	base := 0
	for i := range copies {
		if bhRichness(copies[i]) >= bhRichness(copies[base]) {
			base = i
		}
	}
	m := copies[base]
	m.Properties = make(map[string]any, len(copies[base].Properties))
	for k, v := range copies[base].Properties {
		m.Properties[k] = v
	}
	for i, o := range copies {
		if i == base {
			continue
		}
		for k, v := range o.Properties {
			if cur, ok := m.Properties[k]; !ok || bhEmptyValue(cur) {
				m.Properties[k] = v
			}
		}
		fillStr := func(dst *string, src string) {
			if *dst == "" {
				*dst = src
			}
		}
		fillStr(&m.PrimaryGroupSID, o.PrimaryGroupSID)
		fillStr(&m.ComputerSID, o.ComputerSID)
		fillStr(&m.UserSID, o.UserSID)
		if len(m.Aces) == 0 && len(o.Aces) > 0 {
			// Whether the object inherits its container's ACEs belongs to the read of its ACL: a
			// run that did not collect ACLs writes false, not null.
			m.Aces, m.IsACLProtected = o.Aces, o.IsACLProtected
			if v, ok := o.Properties["isaclprotected"]; ok {
				m.Properties["isaclprotected"] = v
			}
		}
		if len(m.Members) == 0 {
			m.Members = o.Members
		}
		if len(m.Links) == 0 {
			m.Links = o.Links
		}
		if len(m.Trusts) == 0 {
			m.Trusts = o.Trusts
		}
		if len(m.AllowedToDelegate) == 0 {
			m.AllowedToDelegate = o.AllowedToDelegate
		}
		if len(m.AllowedToAct) == 0 {
			m.AllowedToAct = o.AllowedToAct
		}
		if len(m.HasSIDHistory) == 0 {
			m.HasSIDHistory = o.HasSIDHistory
		}
		if len(m.DumpSMSAPassword) == 0 {
			m.DumpSMSAPassword = o.DumpSMSAPassword
		}
		if m.EnabledCertTemplates == nil {
			m.EnabledCertTemplates = o.EnabledCertTemplates
		}
		if m.GPOChanges == nil {
			m.GPOChanges = o.GPOChanges
		}
		if m.GroupLink == nil {
			m.GroupLink = o.GroupLink
		}
		if m.IsACLProtected == nil {
			m.IsACLProtected = o.IsACLProtected
		}
		m.Sessions = bhUnionSessions(m.Sessions, o.Sessions)
		m.PrivilegedSessions = bhUnionSessions(m.PrivilegedSessions, o.PrivilegedSessions)
		m.RegistrySessions = bhUnionSessions(m.RegistrySessions, o.RegistrySessions)
		m.LocalAdmins = bhBetterList(m.LocalAdmins, o.LocalAdmins)
		m.RemoteDesktopUsers = bhBetterList(m.RemoteDesktopUsers, o.RemoteDesktopUsers)
		m.PSRemoteUsers = bhBetterList(m.PSRemoteUsers, o.PSRemoteUsers)
		m.DcomUsers = bhBetterList(m.DcomUsers, o.DcomUsers)
		m.LocalGroups = bhMergeLocalGroups(m.LocalGroups, o.LocalGroups)
		m.UserRights = bhMergeUserRights(m.UserRights, o.UserRights)
		m.DCRegistryData = bhMergeDCRegistry(m.DCRegistryData, o.DCRegistryData)
		m.CARegistryData = bhMergeCARegistry(m.CARegistryData, o.CARegistryData)
	}
	return m
}

// bhRichness scores how much a copy of an object holds: its non-empty properties and its ACEs.
func bhRichness(n bhRawNode) int {
	score := len(n.Aces)
	for _, v := range n.Properties {
		if !bhEmptyValue(v) {
			score++
		}
	}
	return score
}

// bhEmptyValue reports a property value that says nothing: null, "", [] or {}.
func bhEmptyValue(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return strings.TrimSpace(x) == ""
	case []any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	}
	return false
}

// bhBetterList picks the host collection to keep: a collected one over one that was not, then
// the one with more results.
func bhBetterList(a, b bhList[bhPrincipalRef]) bhList[bhPrincipalRef] {
	if b.Collected != a.Collected {
		if b.Collected {
			return b
		}
		return a
	}
	if len(b.Items) > len(a.Items) {
		return b
	}
	return a
}

// bhUnionSessions keeps the sessions of both copies, each user and computer pair once.
func bhUnionSessions(a, b bhList[bhSessionRef]) bhList[bhSessionRef] {
	if len(b.Items) == 0 {
		a.Collected = a.Collected || b.Collected
		return a
	}
	seen := make(map[bhSessionRef]bool, len(a.Items)+len(b.Items))
	out := bhList[bhSessionRef]{Collected: a.Collected || b.Collected, Items: make([]bhSessionRef, 0, len(a.Items)+len(b.Items))}
	for _, list := range [][]bhSessionRef{a.Items, b.Items} {
		for _, s := range list {
			k := bhSessionRef{UserSID: strings.ToUpper(s.UserSID), ComputerSID: strings.ToUpper(s.ComputerSID)}
			if !seen[k] {
				seen[k] = true
				out.Items = append(out.Items, s)
			}
		}
	}
	return out
}

// bhMergeLocalGroups keeps each local group once, preferring a collected copy with more members.
func bhMergeLocalGroups(a, b []bhLocalGroup) []bhLocalGroup {
	if len(b) == 0 {
		return a
	}
	out := append([]bhLocalGroup(nil), a...)
	at := map[string]int{}
	for i, g := range out {
		at[strings.ToUpper(g.ObjectIdentifier)] = i
	}
	for _, g := range b {
		i, ok := at[strings.ToUpper(g.ObjectIdentifier)]
		if !ok {
			at[strings.ToUpper(g.ObjectIdentifier)] = len(out)
			out = append(out, g)
			continue
		}
		cur := out[i]
		if (g.Collected && !cur.Collected) || (g.Collected == cur.Collected && len(g.Results) > len(cur.Results)) {
			out[i] = g
		}
	}
	return out
}

// bhMergeUserRights keeps each privilege once, preferring a collected copy with more holders.
func bhMergeUserRights(a, b []bhUserRight) []bhUserRight {
	if len(b) == 0 {
		return a
	}
	out := append([]bhUserRight(nil), a...)
	at := map[string]int{}
	for i, r := range out {
		at[strings.ToLower(r.Privilege)] = i
	}
	for _, r := range b {
		i, ok := at[strings.ToLower(r.Privilege)]
		if !ok {
			at[strings.ToLower(r.Privilege)] = len(out)
			out = append(out, r)
			continue
		}
		cur := out[i]
		if (r.Collected && !cur.Collected) || (r.Collected == cur.Collected && len(r.Results) > len(cur.Results)) {
			out[i] = r
		}
	}
	return out
}

func bhMergeRegValue(a, b *bhRegValue) *bhRegValue {
	if a == nil || (!a.Collected && b != nil && b.Collected) {
		return b
	}
	return a
}

func bhMergeDCRegistry(a, b *bhDCRegistryData) *bhDCRegistryData {
	if a == nil || b == nil {
		if a == nil {
			return b
		}
		return a
	}
	out := *a
	out.CertificateMappingMethods = bhMergeRegValue(a.CertificateMappingMethods, b.CertificateMappingMethods)
	out.StrongCertBinding = bhMergeRegValue(a.StrongCertBinding, b.StrongCertBinding)
	return &out
}

func bhMergeCARegistry(a, b *bhCARegistryData) *bhCARegistryData {
	if a == nil || b == nil {
		if a == nil {
			return b
		}
		return a
	}
	out := *a
	if !out.CASecurity.Collected && b.CASecurity.Collected {
		out.CASecurity = b.CASecurity
	}
	if !out.IsUserSpecifiesSanEnabled.Collected && b.IsUserSpecifiesSanEnabled.Collected {
		out.IsUserSpecifiesSanEnabled = b.IsUserSpecifiesSanEnabled
	}
	return &out
}

// bhEnvelope is one {meta, data} object: a SharpHound file, or one member of KeylineAD's
// multi-file map.
type bhEnvelope struct {
	name     string
	badType  int    // records with a property of another type than kad reads
	badFirst string // the first of them
	meta     bhMeta
	hasMeta  bool
	items    []bhRawNode
	skipped  int
	hasData  bool
	brokenAt string // non-empty when the stream broke inside this envelope
}

type bhMeta struct {
	Type    string `json:"type"`
	Count   int    `json:"count"`
	Version int    `json:"version"`
}

// addStream decodes one JSON document. A UTF-8 byte-order mark is skipped (SharpHound and
// PowerShell on Windows can write one). Records are decoded one at a time, so one record of an
// unexpected shape is skipped and counted without dropping the rest of the file, while a file
// that is cut off or not JSON at all fails the import (or, with AllowPartial, keeps what was
// read and says so).
func (a *bhAccumulator) addStream(r io.Reader, name string) error {
	br := bufio.NewReaderSize(r, 1<<20)
	if head, err := br.Peek(3); err == nil && head[0] == 0xEF && head[1] == 0xBB && head[2] == 0xBF {
		_, _ = br.Discard(3)
	} else if len(head) >= 2 && (head[0] == 0xFF && head[1] == 0xFE || head[0] == 0xFE && head[1] == 0xFF) {
		return fmt.Errorf("%s is UTF-16 encoded; save it as UTF-8 and import again", displayName(name))
	}
	dec := json.NewDecoder(br)
	a.stopped = false
	if err := a.addDocument(dec, name); err != nil {
		return err
	}
	// Files put together with "cat" hold one document after the other.
	for !a.stopped {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		var capErr *bhCapError
		if errors.As(err, &capErr) {
			return capErr
		}
		if err != nil || tok != json.Delim('{') {
			a.warnings = append(a.warnings, displayName(name)+" holds something else after its JSON, which was ignored")
			return nil
		}
		if err := a.addObject(dec, name); err != nil {
			return err
		}
	}
	return nil
}

// addDocument reads the first JSON document of a file.
func (a *bhAccumulator) addDocument(dec *json.Decoder, name string) error {
	label := displayName(name)
	tok, err := dec.Token()
	if err != nil {
		if errors.Is(err, io.EOF) {
			// An empty file carries no records; note it and go on.
			a.warnings = append(a.warnings, label+" is empty and was skipped")
			return nil
		}
		return a.broken(label, dec, err, nil)
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		if name == "" {
			return fmt.Errorf("unrecognized BloodHound JSON format")
		}
		// Valid JSON that is not a BloodHound file (an array, a scalar): ignore it, to its end.
		if d == '[' {
			_ = skipBHValue(dec, 1)
		}
		return nil
	}
	return a.addObject(dec, name)
}

// addObject reads a JSON object whose opening brace has been read.
func (a *bhAccumulator) addObject(dec *json.Decoder, name string) error {
	label := displayName(name)
	top := &bhEnvelope{name: name}
	var subs []*bhEnvelope
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return a.broken(label, dec, err, a.envelopes(top, subs))
		}
		key, _ := kt.(string)
		switch key {
		case "meta":
			if err := dec.Decode(&top.meta); err != nil {
				if bhFatal(err) {
					return a.broken(label, dec, err, a.envelopes(top, subs))
				}
			} else {
				top.hasMeta = true
			}
		case "data":
			top.hasData = true
			if err := decodeBHArray(dec, top, a.budget); err != nil {
				return a.broken(label, dec, err, a.envelopes(top, subs))
			}
		default:
			// KeylineAD's map format nests {"users.json": {meta, data}, ...}; anything else is
			// skipped without being kept in memory.
			sub := &bhEnvelope{name: key}
			isEnv, err := decodeBHNested(dec, sub, a.budget)
			if err != nil {
				return a.broken(label, dec, err, a.envelopes(top, append(subs, sub)))
			}
			if isEnv {
				subs = append(subs, sub)
			}
		}
	}
	if _, err := dec.Token(); err != nil { // the closing brace
		return a.broken(label, dec, err, a.envelopes(top, subs))
	}
	for _, e := range a.envelopes(top, subs) {
		a.addEnvelope(name, e)
	}
	return nil
}

// envelopes lists the envelopes of one document that carry records.
func (a *bhAccumulator) envelopes(top *bhEnvelope, subs []*bhEnvelope) []*bhEnvelope {
	var out []*bhEnvelope
	if top.hasData || top.hasMeta {
		out = append(out, top)
	}
	for _, s := range subs {
		if s.hasData || s.hasMeta {
			out = append(out, s)
		}
	}
	return out
}

func (a *bhAccumulator) addEnvelope(file string, e *bhEnvelope) {
	if !e.hasData {
		if inferBHTypeFromName(e.meta.Type) != "" { // "Data" for "data", for example: JSON keys have to match exactly
			a.warnings = append(a.warnings, fmt.Sprintf("%s says it holds %s, but has no list named \"data\"; nothing in it was imported", cmp.Or(e.name, displayName(file)), e.meta.Type))
		}
		return
	}
	a.sawEnvelope = true
	kind := strings.ToLower(e.meta.Type)
	if kind == "" {
		kind = inferBHTypeFromName(e.name)
	}
	if kind == "" && file != "" && e.name != file {
		kind = inferBHTypeFromName(file)
	}
	if kind == "" {
		return
	}
	if a.loose && e.name == "" && e.meta.Type == "" {
		return
	}
	src := e.name
	switch {
	case file == "" && e.name == "":
		src = kind + ".json"
	case file != "" && e.name != file:
		src = file + " (" + e.name + ")"
	}
	if len(e.items) == 0 && e.skipped == 0 && !e.hasMeta && a.loose {
		return
	}
	a.buckets[kind] = append(a.buckets[kind], e.items...)
	if e.badType > 0 {
		a.warnings = append(a.warnings, fmt.Sprintf("%s: %d record(s) hold a value of a type BloodHound does not write (the first: %s); such a value counts as not collected", src, e.badType, e.badFirst))
	}
	a.sourceFiles = append(a.sourceFiles, model.SourceFile{Name: src, Type: kind, Records: len(e.items), Skipped: e.skipped})
	if e.skipped > 0 {
		msg := fmt.Sprintf("%s: %d of %d record(s) did not match the expected schema and were skipped", src, e.skipped, e.skipped+len(e.items))
		if kind == "domains" {
			a.domainSkipped = true
			// A lost domain record takes the domain ACL (DCSync), trusts, MachineAccountQuota,
			// functional level and the root's GPO links with it: never a quiet note.
			a.warnings = append(a.warnings, msg+"; the domain ACL, trusts, MachineAccountQuota and functional level of the skipped domain(s) are missing")
		} else {
			a.warnings = append(a.warnings, msg)
		}
	}
	// SharpHound and bloodhound.py write the record count in meta; fewer than that means records
	// went missing between the collector and here.
	if held := len(e.items) + e.skipped; e.hasMeta && e.meta.Count > 0 && e.meta.Count != held && e.brokenAt == "" {
		note := "the collection may be incomplete"
		if held > e.meta.Count {
			note = "records were added after collection; all of them were read"
		}
		a.warnings = append(a.warnings, fmt.Sprintf("%s: meta.count says %d record(s) but the file holds %d; %s", src, e.meta.Count, held, note))
	}
	if e.brokenAt != "" {
		a.warnings = append(a.warnings, fmt.Sprintf("%s is cut off or corrupted (%s); imported the %d record(s) before the break, the rest of this file is missing", src, e.brokenAt, len(e.items)))
	}
}

// broken reports a JSON file that does not parse. Without AllowPartial it fails the import;
// with it, the envelopes read so far are kept and flagged.
func (a *bhAccumulator) broken(label string, dec *json.Decoder, err error, partial []*bhEnvelope) error {
	a.stopped = true
	where := fmt.Sprintf("byte %d: %v", dec.InputOffset(), err)
	if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
		where = fmt.Sprintf("ends after %d bytes in the middle of the JSON", dec.InputOffset())
	}
	var capErr *bhCapError
	if errors.As(err, &capErr) {
		return capErr
	}
	if !a.opt.AllowPartial {
		return fmt.Errorf("%s is not valid JSON (%s): the file looks cut off or corrupted, so the import stopped instead of reporting a partial domain as complete. Re-export it, or import with --allow-partial to keep what parsed", label, where)
	}
	if len(partial) == 0 {
		a.warnings = append(a.warnings, fmt.Sprintf("%s is cut off or corrupted (%s); nothing in it could be imported", label, where))
		return nil
	}
	for _, e := range partial {
		e.brokenAt = where
		a.addEnvelope(labelFile(label), e)
	}
	return nil
}

func labelFile(label string) string {
	if label == "the JSON input" {
		return ""
	}
	return label
}

func displayName(name string) string {
	if name == "" {
		return "the JSON input"
	}
	return name
}

// bhBoolProps and bhNumberProps are the properties the import reads as true or false and as numbers.
var (
	bhBoolProps = []string{"admincount", "blocksinheritance", "dontreqpreauth", "enabled", "encryptedtextpwdallowed", "enrolleesuppliessubject",
		"gmsa", "haslaps", "isaclprotected", "isdc", "isuserspecifiessanenabled", "nosecurityextension", "passwordnotreqd", "pwdneverexpires",
		"requiresmanagerapproval", "subjectaltrequiredns", "subjectaltrequireupn", "trustedtoauth", "unconstraineddelegation", "usedeskeyonly"}
	bhNumberProps = []string{"authorizedsignatures", "lastlogontimestamp", "machineaccountquota", "pwdlastset", "schemaversion", "useraccountcontrol", "whencreated"}
)

// bhWrongType names the first property whose value has a type the import cannot read, "" for none.
// Such a value counts as missing.
func bhWrongType(p map[string]any) string {
	for _, k := range bhBoolProps {
		switch p[k].(type) {
		case nil, bool:
		case float64:
			if k != "admincount" { // some collectors write the attribute's number
				return k
			}
		default:
			return k
		}
	}
	for _, k := range bhNumberProps {
		switch v := p[k].(type) {
		case nil, float64:
		case string:
			if _, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err != nil && strings.TrimSpace(v) != "" {
				return k
			}
		default:
			return k
		}
	}
	return ""
}

// decodeBHArray reads the "data" array one record at a time, each one counted against budget.
func decodeBHArray(dec *json.Decoder, e *bhEnvelope, budget *bhRecordBudget) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok == nil {
		return nil // "data": null
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		e.hasData = false // not a record array; ignore like a non-BloodHound file
		return nil
	}
	for dec.More() {
		if err := budget.take(); err != nil {
			return err
		}
		var n bhRawNode
		if err := dec.Decode(&n); err != nil {
			if bhFatal(err) {
				return err
			}
			e.skipped++ // decoded past this record; keep going
			continue
		}
		if key := bhWrongType(n.Properties); key != "" {
			if e.badType++; e.badFirst == "" {
				e.badFirst = fmt.Sprintf("%s is %.40q", key, fmt.Sprint(n.Properties[key]))
				if name := propStr(n.Properties, "name"); name != "" {
					e.badFirst += fmt.Sprintf(" on %.80q", name)
				}
			}
		}
		e.items = append(e.items, n)
	}
	_, err = dec.Token() // ']'
	return err
}

// decodeBHNested reads the value of a top-level key that is not meta or data. It returns true
// when the value is a {meta, data} envelope (KeylineAD's multi-file map format).
func decodeBHNested(dec *json.Decoder, e *bhEnvelope, budget *bhRecordBudget) (bool, error) {
	tok, err := dec.Token()
	if err != nil {
		return false, err
	}
	d, isDelim := tok.(json.Delim)
	if !isDelim {
		return false, nil // a scalar value, already consumed
	}
	if d == '[' {
		return false, skipBHValue(dec, 1)
	}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return false, err
		}
		switch kt {
		case "meta":
			if err := dec.Decode(&e.meta); err != nil {
				if bhFatal(err) {
					return false, err
				}
			} else {
				e.hasMeta = true
			}
		case "data":
			e.hasData = true
			if err := decodeBHArray(dec, e, budget); err != nil {
				return false, err
			}
		default:
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return false, err
			}
		}
	}
	_, err = dec.Token() // '}'
	return e.hasData || e.hasMeta, err
}

// skipBHValue consumes tokens until the container opened before the call is closed.
func skipBHValue(dec *json.Decoder, depth int) error {
	for depth > 0 {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '[', '{':
				depth++
			default:
				depth--
			}
		}
	}
	return nil
}

// bhFatal reports a decode error after which the stream cannot continue: bad syntax or the
// end of the input. A type mismatch inside one record is not fatal: the decoder has read the
// whole record before it reports one.
func bhFatal(err error) bool {
	var syn *json.SyntaxError
	var capErr *bhCapError
	return errors.As(err, &syn) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) || errors.As(err, &capErr)
}

// bhCappedReader fails (never truncates) once one entry, or the archive as a whole, passes its
// uncompressed-size cap.
type bhCappedReader struct {
	r     io.Reader
	name  string
	n     int64
	limit int64
	total *int64
}

type bhCapError struct{ msg string }

func (e *bhCapError) Error() string { return e.msg }

func (c *bhCappedReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	*c.total += int64(n)
	if c.n > c.limit {
		return n, &bhCapError{fmt.Sprintf("%s exceeds the %d MiB per-entry limit, refusing to import a possibly malicious archive", c.name, c.limit>>20)}
	}
	if *c.total > maxBHTotalBytes {
		return n, &bhCapError{fmt.Sprintf("archive exceeds the %d MiB aggregate uncompressed-size limit, refusing to import (possible resource-exhaustion attempt)", maxBHTotalBytes>>20)}
	}
	return n, err
}

// bhFunctionalLevels maps BloodHound's functionallevel strings to msDS-Behavior-Version values.
var bhFunctionalLevels = map[string]int{
	"2000": 0, "2000 mixed/native": 0, "2003 interim": 1, "2003": 2, "2008": 3, "2008 r2": 4,
	"2012": 5, "2012 r2": 6, "2016": 7, "2025": 10,
}

// bhFunctionalLevel parses a functional level that BloodHound writes as a Windows version
// ("2012 R2", "2016") or KeylineAD's own export writes as the raw number ("6").
func bhFunctionalLevel(v any) (int, bool) {
	switch t := v.(type) {
	case float64:
		return int(t), true
	case string:
		key := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(t), "Windows Server ")))
		if lvl, ok := bhFunctionalLevels[key]; ok {
			return lvl, true
		}
		var n int
		if _, err := fmt.Sscanf(key, "%d", &n); err == nil && n >= 0 && n <= 10 && fmt.Sprint(n) == key {
			return n, true
		}
	}
	return 0, false
}

// bhACL is what an object's BloodHound ACE list turns into.
type bhACL struct {
	ACEs       []model.ACE
	OwnerSID   string
	GMSAReader []string    // ReadGMSAPassword principals
	CASecurity []model.ACE // ManageCA / ManageCertificates / CA Enroll (CA security descriptor)
	seen       map[string]bool
}

// bhNormSID strips the "DOMAIN.FQDN-" prefix SharpHound puts on well-known and BUILTIN SIDs
// ("CORP.LOCAL-S-1-5-32-544"), so they match the plain SIDs the checks and the graph use.
func bhNormSID(sid string) string {
	if strings.HasPrefix(sid, "S-1-") {
		return sid
	}
	if idx := strings.Index(sid, "-S-1-"); idx > 0 {
		return sid[idx+1:]
	}
	return sid
}

// bhRID returns the RID of a SID such as S-1-5-21-..-513.
func bhRID(sid string) int {
	idx := strings.LastIndex(sid, "-")
	if idx < 0 {
		return 0
	}
	var n int
	_, _ = fmt.Sscanf(sid[idx+1:], "%d", &n)
	return n
}

func hydrateScanData(buckets map[string][]bhRawNode) (*model.ScanData, error) {
	// Ages are measured from the day the data was collected, as for an ADExplorer snapshot.
	now := bhCollectedAt(buckets, time.Now().UTC())
	data := &model.ScanData{
		RunDate: now,
		Version: "bh-import",
	}
	cov := &model.Coverage{Source: "bloodhound"}
	cov.Notes = append(cov.Notes, "Ages are measured from "+now.Format("2006-01-02")+": the newest logon in this data, or today if it has none.")
	cov.Notes = append(cov.Notes, "Imported from BloodHound/SharpHound data: SYSVOL policy files, DC and CA network or registry probes, and password/lockout policy were not collected.")

	sidToDN := map[string]string{}
	sidToName := map[string]string{}

	appendACL := func(dn, objType string, acl bhACL) {
		if len(acl.ACEs) == 0 && acl.OwnerSID == "" {
			return
		}
		data.ACLs = append(data.ACLs, model.ObjectACL{ObjectDN: dn, ObjectType: objType, OwnerSID: acl.OwnerSID, ACEs: acl.ACEs})
	}

	// Domains
	domainSeen := map[string]bool{}
	for _, d := range buckets["domains"] {
		fqdn := propStr(d.Properties, "name", "domain")
		dn := propStr(d.Properties, "distinguishedname")
		if dn == "" && fqdn != "" {
			dn = fqdnToDN(fqdn)
		}
		info := model.DomainInfo{
			FQDN:                fqdn,
			SID:                 d.ObjectIdentifier,
			MachineAccountQuota: propInt(d.Properties, "machineaccountquota"),
		}
		if fl, ok := bhFunctionalLevel(d.Properties["functionallevel"]); ok {
			info.DomainFunctionalLevel = fl
		}
		var links []model.GPLink
		for _, l := range d.Links {
			links = append(links, model.GPLink{GUID: "{" + strings.Trim(l.GUID, "{}") + "}", Enforced: l.IsEnforced})
		}
		// The first domain becomes the primary one; the others of a merged forest export are kept
		// beside it. Rules and the attack graph cover every domain.
		primary := false
		if data.Domain == nil {
			data.Domain = &info
			data.DomainGPLinks = links
			primary = true
		} else if !strings.EqualFold(data.Domain.SID, info.SID) && !domainSeen[strings.ToUpper(info.SID)] {
			info.GPLinks = links
			data.ExtraDomains = append(data.ExtraDomains, info)
		}
		domainSeen[strings.ToUpper(info.SID)] = true
		if d.ObjectIdentifier != "" && dn != "" {
			sidToDN[d.ObjectIdentifier] = dn
			sidToName[d.ObjectIdentifier] = fqdn
		}
		appendACL(dn, "domain", fromBHACL(d.Aces))
		cov.Trusts = true
		for _, t := range d.Trusts {
			dir := 0
			switch strings.ToLower(strings.TrimSpace(string(t.TrustDirection))) {
			case "inbound", "1":
				dir = 1
			case "outbound", "2":
				dir = 2
			case "bidirectional", "3":
				dir = 3
			}
			attrs := 0
			// The numbers are SharpHound's and bloodhound.py's TrustType enum: ParentChild 0,
			// CrossLink 1, Forest 2, External 3, Unknown 4.
			switch strings.ToLower(strings.TrimSpace(string(t.TrustType))) {
			case "parentchild", "crosslink", "treeroot", "shortcut", "0", "1":
				attrs |= 0x20 // WITHIN_FOREST
			case "forest", "2":
				attrs |= 0x8 // FOREST_TRANSITIVE
				if !t.SidFilteringEnabled {
					attrs |= 0x40 // TREAT_AS_EXTERNAL: SID history crosses the trust
				}
			default: // External / Unknown
				if t.SidFilteringEnabled {
					attrs |= 0x4 // QUARANTINED_DOMAIN
				}
				if !t.IsTransitive {
					attrs |= 0x1 // NON_TRANSITIVE
				}
			}
			if t.TGTDelegationEnabled != nil && *t.TGTDelegationEnabled && attrs&0x20 == 0 {
				attrs |= 0x800 // CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION
			}
			partner := strings.ToLower(t.TargetDomainName)
			tr := model.Trust{
				PartnerDN:       "CN=" + partner + ",CN=System," + dn,
				TrustPartner:    partner,
				PartnerSID:      t.TargetDomainSID,
				TrustType:       2,
				TrustDirection:  dir,
				TrustAttributes: attrs,
				IsActive:        dir != 0,

				TGTDelegationUnknown: t.TGTDelegationEnabled == nil,
			}
			if !primary {
				tr.SourceDomainSID = d.ObjectIdentifier
				tr.SourceDomain = strings.ToLower(fqdn)
			}
			data.Trusts = append(data.Trusts, tr)
		}
	}

	// Users
	var userUAC, compUAC bhUACCount
	for _, u := range buckets["users"] {
		name := propStr(u.Properties, "samaccountname", "name")
		short := strings.Split(name, "@")[0]
		dn := propStr(u.Properties, "distinguishedname")
		if dn == "" {
			dn = "CN=" + short + ",CN=Users"
		}
		var uac int64
		if propBool(u.Properties, "dontreqpreauth") {
			uac |= 0x400000
		}
		if propBool(u.Properties, "passwordnotreqd") {
			uac |= 0x20
		}
		if propBool(u.Properties, "pwdneverexpires") {
			uac |= 0x10000
		}
		if propBool(u.Properties, "unconstraineddelegation") {
			uac |= 0x80000
		}
		if propBool(u.Properties, "trustedtoauth") {
			uac |= 0x1000000
		}
		raw, read := bhUAC(u.Properties, "encryptedtextpwdallowed", "usedeskeyonly")
		userUAC.add(u.ObjectIdentifier, read)
		if read {
			// ENCRYPTED_TEXT_PWD_ALLOWED (reversible encryption), USE_DES_KEY_ONLY
			uac |= raw & (0x80 | 0x200000)
		}
		spns := propStrings(u.Properties, "serviceprincipalnames")
		// SharpHound lists constrained-delegation targets as SPNs in the "allowedtodelegate"
		// property; AllowedToDelegate[] holds the resolved computer SIDs, turned into SPNs below.
		delTargets := propStrings(u.Properties, "allowedtodelegate")
		if len(delTargets) == 0 {
			for _, dt := range u.AllowedToDelegate {
				delTargets = append(delTargets, dt.ObjectIdentifier)
			}
		}
		delType := ""
		if uac&0x80000 != 0 {
			delType = "unconstrained"
		} else if len(delTargets) > 0 {
			delType = "constrained"
		}
		sidHist := append([]string(nil), u.HasSIDHistory...)
		adminCnt := 0
		if propBool(u.Properties, "admincount") || propInt(u.Properties, "admincount") > 0 {
			adminCnt = 1
		}
		acc := model.Account{
			SAMAccountName:       short,
			DisplayName:          propStr(u.Properties, "displayname"),
			Email:                propStr(u.Properties, "email"),
			DN:                   dn,
			SID:                  u.ObjectIdentifier,
			SIDHistory:           sidHist,
			IsEnabled:            propBoolDefault(u.Properties, "enabled", true),
			PasswordNeverExpires: propBool(u.Properties, "pwdneverexpires"),
			PasswordNotRequired:  propBool(u.Properties, "passwordnotreqd"),
			SPNs:                 spns,
			UAC:                  uac,
			AllowedToDelegateTo:  delTargets,
			DelegationType:       delType,
			AdminCount:           adminCnt,
			PrimaryGroupID:       bhRID(u.PrimaryGroupSID),
			WhenCreated:          propUnixTime(u.Properties, "whencreated"),
			Domain:               strings.ToLower(propStr(u.Properties, "domain")),
			ACLProtected:         bhACLProtected(u),
		}
		acc.SupportedEncTypes, acc.EncTypesSet = bhEncTypes(u.Properties)
		if _, ok := u.Properties["lastlogontimestamp"]; ok {
			cov.LogonTimestamps = true
			if ll := propUnixTime(u.Properties, "lastlogontimestamp"); ll != nil {
				acc.LastLogon = ll
				acc.IsActive = now.Sub(*ll) < 90*24*time.Hour
				acc.IsStaleLogin = now.Sub(*ll) > 90*24*time.Hour
			} else {
				acc.NeverLoggedOn = true
			}
		}
		if ps := propUnixTime(u.Properties, "pwdlastset"); ps != nil {
			acc.PasswordLastSet = ps
			acc.IsPasswordStale = now.Sub(*ps) > 365*24*time.Hour
		}
		// The primary domain's krbtgt: its pwdLastSet is the KRBTGT key age the rules check.
		if strings.EqualFold(short, "krbtgt") && data.Domain != nil && acc.PasswordLastSet != nil &&
			strings.HasSuffix(strings.ToUpper(u.ObjectIdentifier), strings.ToUpper(data.Domain.SID)+"-502") {
			data.Domain.KRBTGTPasswordLastSet = acc.PasswordLastSet
			data.Domain.KRBTGTPasswordAge = int(now.Sub(*acc.PasswordLastSet).Hours() / 24)
		}
		for _, a := range u.AllowedToAct {
			acc.AllowedToActPrincipals = append(acc.AllowedToActPrincipals, bhNormSID(a.ObjectIdentifier))
		}
		// SharpHound and bloodhound.py collect the description and the userPassword /
		// unixUserPassword attributes; flag a description that holds a credential value
		// (model.DescriptionHasCredential), the same test the LDAP collector uses.
		if _, ok := u.Properties["description"]; ok {
			cov.Descriptions = true
			acc.DescriptionFlagged = model.DescriptionHasCredential(propStr(u.Properties, "description"))
		}
		acc.HasUserPassword = propStr(u.Properties, "userpassword") != ""
		acc.HasUnixUserPassword = propStr(u.Properties, "unixpassword", "unixuserpassword") != ""
		data.Accounts = append(data.Accounts, acc)
		if u.ObjectIdentifier != "" {
			sidToDN[u.ObjectIdentifier] = dn
			sidToName[u.ObjectIdentifier] = short
		}
		objACL := fromBHACL(u.Aces)
		if len(u.Aces) > 0 {
			cov.AllACLs = true
		}
		appendACL(dn, "user", objACL)
		// A gMSA's 240-byte password rotates automatically and is unlike a human-chosen one;
		// BloodHound CE marks gMSAs with the "gmsa" property and ReadGMSAPassword ACEs, and older
		// exports put them in CN=Managed Service Accounts (a "$" suffix alone is not enough:
		// AZUREADSSOACC$ and trust accounts end in "$" too).
		isGMSA := propBool(u.Properties, "gmsa") || len(objACL.GMSAReader) > 0 ||
			strings.Contains(strings.ToLower(dn), "cn=managed service accounts,")
		if isGMSA {
			data.GMSAs = append(data.GMSAs, model.ManagedServiceAccount{
				SAMAccountName:              short,
				DN:                          dn,
				IsGMSA:                      true,
				SPNs:                        spns,
				PasswordLastSet:             propUnixTime(u.Properties, "pwdlastset"),
				PrincipalsAllowedToRetrieve: objACL.GMSAReader,
			})
			data.GMSAsCollected = true
		}
		ensureDomainFallback(data, propStr(u.Properties, "domain"), propStr(u.Properties, "domainsid"))
		// Recorded on the account's own domain: in a merged forest export the SSO account can sit
		// in any domain, and the rules judge each domain against its own computers.
		// The connector account is also kept on the primary domain, where forest-wide rules read it.
		if info := domainInfoFor(data, propStr(u.Properties, "domain"), dn); info != nil {
			if strings.EqualFold(short, "AZUREADSSOACC$") {
				info.EntraIDSyncDetected = true
				info.EntraIDSSOAccount = short
				data.Domain.EntraIDSyncDetected = true
			} else if role := model.HybridAccountRole(short); role != "" && role != "Entra Kerberos object" {
				info.EntraIDSyncDetected = true
				data.Domain.EntraIDSyncDetected = true
				if strings.HasPrefix(strings.ToUpper(short), "MSOL_") {
					info.MSOnlineAccount = short
					if data.Domain.MSOnlineAccount == "" {
						data.Domain.MSOnlineAccount = short
					}
				}
			}
		}
	}

	cov.UserUACFlags = userUAC.complete()

	// Computers & DCs
	compHost := map[string]string{} // computer SID -> DNS host name, for delegation SPNs
	var unverifiedDCNames []string  // looks like a DC by name/OS, but isdc/OU DN was never set
	for _, c := range buckets["computers"] {
		name := propStr(c.Properties, "name", "samaccountname")
		short := strings.TrimSuffix(strings.Split(name, ".")[0], "$")
		dn := propStr(c.Properties, "distinguishedname")
		if dn == "" {
			dn = "CN=" + short + ",CN=Computers"
		}
		isDC := propBool(c.Properties, "isdc") || strings.Contains(strings.ToLower(dn), "ou=domain controllers,")
		if !isDC && dcRoleSuspected(name, propStr(c.Properties, "operatingsystem")) {
			unverifiedDCNames = append(unverifiedDCNames, name)
		}
		objACL := fromBHACL(c.Aces)
		if len(c.Aces) > 0 {
			cov.AllACLs = true
		}
		aces := objACL.ACEs
		localAdmins := extractBHIDs(c.LocalAdmins.Items)
		canRDP := extractBHIDs(c.RemoteDesktopUsers.Items)
		canPSRemote := extractBHIDs(c.PSRemoteUsers.Items)
		execDCOM := extractBHIDs(c.DcomUsers.Items)
		if lg := bhLocalGroupAccess(c); lg.collected {
			localAdmins = mergeIDs(localAdmins, lg.admins)
			canRDP = mergeIDs(canRDP, lg.rdp)
			canPSRemote = mergeIDs(canPSRemote, lg.psRemote)
			execDCOM = mergeIDs(execDCOM, lg.dcom)
			cov.HostSweep = true
		}
		compDomain := strings.ToLower(propStr(c.Properties, "domain"))
		// The Seamless SSO account is a computer object, so SharpHound lists it with the
		// computers (AZUREADSSOACC.CORP.LOCAL). Recorded on its own domain and the primary, as
		// the users branch does for hand-built data.
		if strings.EqualFold(short, "AZUREADSSOACC") {
			if info := domainInfoFor(data, compDomain, dn); info != nil {
				info.EntraIDSyncDetected = true
				info.EntraIDSSOAccount = "AZUREADSSOACC$"
				data.Domain.EntraIDSyncDetected = true
			}
		}
		sessions := extractBHSessions(c.Sessions.Items, c.PrivilegedSessions.Items, c.RegistrySessions.Items)
		if len(localAdmins)+len(canRDP)+len(canPSRemote)+len(execDCOM)+len(sessions) > 0 {
			cov.HostSweep = true
		}
		var actPrincipals []string
		for _, a := range c.AllowedToAct {
			actPrincipals = append(actPrincipals, bhNormSID(a.ObjectIdentifier))
		}
		if isDC {
			data.DCs = append(data.DCs, model.DomainController{
				Hostname:               name,
				DN:                     dn,
				SID:                    c.ObjectIdentifier,
				OperatingSystem:        propStr(c.Properties, "operatingsystem"),
				ACEs:                   aces,
				LocalAdmins:            localAdmins,
				CanRDP:                 canRDP,
				CanPSRemote:            canPSRemote,
				ExecuteDCOM:            execDCOM,
				ActiveSessions:         sessions,
				AllowedToActPrincipals: actPrincipals,
				LastLogon:              propUnixTime(c.Properties, "lastlogontimestamp"),
				PasswordLastSet:        propUnixTime(c.Properties, "pwdlastset"),
				PrimaryGroupID:         bhRID(c.PrimaryGroupSID),
				Domain:                 compDomain,
			})
			// The certificate-mapping values ESC9, ESC10 and ESC16 depend on. A value that was
			// read but not set (-1) is the OS default: CertificateMappingMethods 0x18 (no UPN
			// mapping). StrongCertificateBindingEnforcement's default changed with patch level,
			// so an unset one stays unknown.
			if rd := c.DCRegistryData; rd != nil {
				dc := &data.DCs[len(data.DCs)-1]
				if v := rd.CertificateMappingMethods; v != nil && v.Collected && v.Value != nil {
					m := *v.Value
					if m < 0 {
						m = 0x18
					}
					dc.CertMappingMethods = &m
				}
				if v := rd.StrongCertBinding; v != nil && v.Collected && v.Value != nil && *v.Value >= 0 {
					b := *v.Value
					dc.StrongCertBinding = &b
				}
			}
		}
		delType := ""
		delTargets := propStrings(c.Properties, "allowedtodelegate")
		if len(delTargets) == 0 {
			for _, dt := range c.AllowedToDelegate {
				delTargets = append(delTargets, dt.ObjectIdentifier)
			}
		}
		if propBool(c.Properties, "unconstraineddelegation") {
			delType = "unconstrained"
		} else if len(delTargets) > 0 {
			delType = "constrained"
		} else if len(actPrincipals) > 0 {
			delType = "resource-based"
		}
		var uac int64
		if propBool(c.Properties, "unconstraineddelegation") {
			uac |= 0x80000
		}
		if propBool(c.Properties, "trustedtoauth") {
			uac |= 0x1000000
		}
		raw, read := bhUAC(c.Properties, "passwordnotreqd")
		compUAC.add(c.ObjectIdentifier, read)
		if read {
			uac |= raw & 0x20 // PASSWD_NOTREQD
		}
		comp := model.Computer{
			Name:                   short,
			DNSHostName:            name,
			DN:                     dn,
			SID:                    c.ObjectIdentifier,
			OperatingSystem:        propStr(c.Properties, "operatingsystem"),
			IsEnabled:              propBoolDefault(c.Properties, "enabled", true),
			HasLAPS:                propBool(c.Properties, "haslaps"),
			UAC:                    uac,
			DelegationType:         delType,
			AllowedToDelegateTo:    delTargets,
			AllowedToActPrincipals: actPrincipals,
			LocalAdmins:            localAdmins,
			CanRDP:                 canRDP,
			CanPSRemote:            canPSRemote,
			ExecuteDCOM:            execDCOM,
			ActiveSessions:         sessions,
			PrimaryGroupID:         bhRID(c.PrimaryGroupSID),
			SPNs:                   propStrings(c.Properties, "serviceprincipalnames"),
			WhenCreated:            propUnixTime(c.Properties, "whencreated"),
			Domain:                 compDomain,
			SIDHistory:             append([]string(nil), c.HasSIDHistory...),
			ACLProtected:           bhACLProtected(c),
		}
		if _, ok := c.Properties["lastlogontimestamp"]; ok {
			if ll := propUnixTime(c.Properties, "lastlogontimestamp"); ll != nil {
				comp.LastLogon = ll
				comp.IsStale = now.Sub(*ll) > 90*24*time.Hour
			}
		}
		comp.PasswordLastSet = propUnixTime(c.Properties, "pwdlastset")
		comp.SupportedEncTypes, comp.EncTypesSet = bhEncTypes(c.Properties)
		data.Computers = append(data.Computers, comp)
		if c.ObjectIdentifier != "" {
			sidToDN[c.ObjectIdentifier] = dn
			sidToName[c.ObjectIdentifier] = short
			compHost[c.ObjectIdentifier] = strings.ToLower(name)
		}
		// A DC's ACEs are kept as an ObjectACL too, as a live scan keeps them: the rules on
		// Tier-0 objects read data.ACLs, the graph reads the DomainController's copy.
		appendACL(dn, "computer", objACL)
		ensureDomainFallback(data, propStr(c.Properties, "domain"), propStr(c.Properties, "domainsid"))
	}
	cov.ComputerUAC = compUAC.complete()
	if len(unverifiedDCNames) > 0 {
		cov.Notes = append(cov.Notes, fmt.Sprintf(
			"DC role unverified (no isdc/OU DN) for %d computer(s) that look like domain controllers by name/OS: %s. The DC count above may undercount them.",
			len(unverifiedDCNames), strings.Join(unverifiedDCNames, ", ")))
	}
	// Delegation targets given as computer SIDs become host SPNs the graph can resolve.
	toSPN := func(list []string) []string {
		out := make([]string, 0, len(list))
		for _, t := range list {
			if host, ok := compHost[t]; ok && strings.HasPrefix(t, "S-1-") {
				out = append(out, "host/"+host)
				continue
			}
			out = append(out, t)
		}
		return out
	}
	// Standalone MSAs, listed on the computers they are installed on.
	smsaHosts := map[string][]string{}
	for _, c := range buckets["computers"] {
		for _, ref := range c.DumpSMSAPassword {
			if hostDN := sidToDN[c.ObjectIdentifier]; hostDN != "" {
				smsaHosts[ref.ObjectIdentifier] = append(smsaHosts[ref.ObjectIdentifier], hostDN)
			}
		}
	}
	for i := range data.Accounts {
		if hosts := smsaHosts[data.Accounts[i].SID]; len(hosts) > 0 {
			data.Accounts[i].ManagedType, data.Accounts[i].InstalledOn = "smsa", hosts
		}
		data.Accounts[i].AllowedToDelegateTo = toSPN(data.Accounts[i].AllowedToDelegateTo)
	}
	for i := range data.Computers {
		data.Computers[i].AllowedToDelegateTo = toSPN(data.Computers[i].AllowedToDelegateTo)
	}

	// Groups
	for _, g := range buckets["groups"] {
		name := propStr(g.Properties, "samaccountname", "name")
		short := strings.Split(name, "@")[0]
		dn := propStr(g.Properties, "distinguishedname")
		if dn == "" {
			dn = "CN=" + short + ",CN=Users"
		}
		if oid := bhNormSID(g.ObjectIdentifier); oid != "" {
			sidToDN[oid] = dn
			sidToName[oid] = short
		}
	}
	for _, g := range buckets["groups"] {
		name := propStr(g.Properties, "samaccountname", "name")
		short := strings.Split(name, "@")[0]
		dn := propStr(g.Properties, "distinguishedname")
		if dn == "" {
			dn = "CN=" + short + ",CN=Users"
		}
		var memDNs []string
		for _, m := range g.Members {
			mid := bhNormSID(m.ObjectIdentifier)
			if targetDN, ok := sidToDN[mid]; ok {
				memDNs = append(memDNs, targetDN)
			} else if mid != "" {
				memDNs = append(memDNs, mid)
			}
		}
		adminCnt := 0
		if propBool(g.Properties, "admincount") || propInt(g.Properties, "admincount") > 0 {
			adminCnt = 1
		}
		data.Groups = append(data.Groups, model.Group{
			SAMAccountName: short,
			DN:             dn,
			SID:            bhNormSID(g.ObjectIdentifier),
			// Privileged by SID only: adminCount is sticky and BloodHound's highvalue is an
			// analyst tag; acl.MarkPrivileged adds nested groups afterwards.
			IsPrivileged: acl.IsProtectedGroupSID(bhNormSID(g.ObjectIdentifier)),
			Members:      memDNs,
			AdminCount:   adminCnt,
			Domain:       strings.ToLower(propStr(g.Properties, "domain")),
			SIDHistory:   append([]string(nil), g.HasSIDHistory...),
			ACLProtected: bhACLProtected(g),
		})
		if len(g.Aces) > 0 {
			cov.AllACLs = true
		}
		appendACL(dn, "group", fromBHACL(g.Aces))
	}

	// GPOs & OUs & Containers
	for _, gpo := range buckets["gpos"] {
		name := strings.Split(propStr(gpo.Properties, "name"), "@")[0]
		dn := propStr(gpo.Properties, "distinguishedname")
		if dn == "" {
			dn = "CN={" + gpo.ObjectIdentifier + "},CN=Policies,CN=System"
		}
		objACL := fromBHACL(gpo.Aces)
		data.GPOs = append(data.GPOs, model.GPO{
			ObjectGUID:  strings.ToUpper(gpo.ObjectIdentifier),
			GUID:        gpo.ObjectIdentifier,
			Name:        name,
			DN:          dn,
			FileSysPath: propStr(gpo.Properties, "gpcpath"),
			ACEs:        objACL.ACEs,
		})
		appendACL(dn, "gpo", bhACL{OwnerSID: objACL.OwnerSID})
	}
	for _, ou := range buckets["ous"] {
		cov.OUs = true
		name := strings.Split(propStr(ou.Properties, "name"), "@")[0]
		dn := propStr(ou.Properties, "distinguishedname")
		var links []string
		var gpLinks []model.GPLink
		for i, l := range ou.Links {
			links = append(links, l.GUID)
			gpLinks = append(gpLinks, model.GPLink{GUID: "{" + strings.Trim(l.GUID, "{}") + "}", Enforced: l.IsEnforced, Order: i + 1})
		}
		objACL := fromBHACL(ou.Aces)
		data.OUs = append(data.OUs, model.OU{
			ObjectGUID:        strings.ToUpper(ou.ObjectIdentifier),
			Name:              name,
			DN:                dn,
			LinkedGPOs:        links,
			GPLinks:           gpLinks,
			BlocksInheritance: propBool(ou.Properties, "blocksinheritance"),
			ACEs:              objACL.ACEs,
		})
		appendACL(dn, "ou", bhACL{OwnerSID: objACL.OwnerSID})
	}
	for _, cont := range buckets["containers"] {
		dn := propStr(cont.Properties, "distinguishedname", "name")
		if strings.Contains(dn, "=") {
			data.Containers = append(data.Containers, model.ADContainer{
				DN:           dn,
				Name:         strings.Split(propStr(cont.Properties, "name"), "@")[0],
				ObjectID:     cont.ObjectIdentifier,
				ACLProtected: bhACLProtected(cont),
			})
		}
		objType := "container"
		if strings.Contains(strings.ToLower(dn), "adminsdholder") {
			objType = "adminsdholder"
		} else if strings.Contains(strings.ToLower(dn), "public key services") {
			objType = "pki"
		}
		before := len(data.ACLs)
		appendACL(dn, objType, fromBHACL(cont.Aces))
		if len(data.ACLs) > before {
			data.ACLs[before].ObjectGUID = strings.ToUpper(cont.ObjectIdentifier)
		}
	}

	if applyBHHostExtras(data, buckets) {
		cov.HostSweep = true
	}

	// ADCS: templates first so CAs can name the templates they publish.
	// Issuance policies (SharpHound CE v6+): OID -> the group msDS-OIDToGroupLink maps it to (ESC13).
	oidGroup := map[string]string{}
	if _, ok := buckets["issuancepolicies"]; ok {
		data.OIDLinksCollected = true
	}
	for _, ip := range buckets["issuancepolicies"] {
		oid := propStr(ip.Properties, "oid", "certtemplateoid")
		if oid == "" || ip.GroupLink == nil || ip.GroupLink.ObjectIdentifier == "" {
			continue
		}
		gsid := bhNormSID(ip.GroupLink.ObjectIdentifier)
		if dn, ok := sidToDN[gsid]; ok {
			oidGroup[oid] = dn
		} else {
			oidGroup[oid] = gsid
		}
	}
	tmplNameByID := map[string]string{}
	for _, t := range buckets["certtemplates"] {
		name := strings.Split(propStr(t.Properties, "name", "displayname"), "@")[0]
		tmplNameByID[strings.ToUpper(t.ObjectIdentifier)] = name
		objACL := fromBHACL(t.Aces)
		if len(t.Aces) > 0 {
			cov.TemplateACLs = true
		}
		data.CertTemplates = append(data.CertTemplates, model.CertTemplate{
			ObjectGUID:              strings.ToUpper(t.ObjectIdentifier),
			Name:                    name,
			DN:                      propStr(t.Properties, "distinguishedname"),
			SchemaVersion:           propInt(t.Properties, "schemaversion"),
			OwnerSID:                objACL.OwnerSID,
			EnrolleeSuppliesSubject: propBool(t.Properties, "enrolleesuppliessubject"),
			RequiresManagerApproval: propBool(t.Properties, "requiresmanagerapproval"),
			AuthorizedSignatures:    propInt(t.Properties, "authorizedsignatures"),
			EKUs:                    propStrings(t.Properties, "ekus"),
			ApplicationPolicies:     propStrings(t.Properties, "certificateapplicationpolicy"),
			ACEs:                    objACL.ACEs,
			EnrollmentFlag:          bhEnrollmentFlag(t.Properties),
			IssuanceOIDs:            propStrings(t.Properties, "issuancepolicies"),
			SubjectAltRequireUPN:    propBool(t.Properties, "subjectaltrequireupn"),
			SubjectAltRequireDNS:    propBool(t.Properties, "subjectaltrequiredns"),
		})
		if _, ok := t.Properties["nosecurityextension"]; ok {
			cov.TemplateFlags = true
		}
		ct := &data.CertTemplates[len(data.CertTemplates)-1]
		for _, oid := range ct.IssuanceOIDs {
			if grp, ok := oidGroup[oid]; ok {
				ct.LinkedGroups = append(ct.LinkedGroups, grp)
			}
		}
	}
	type publisher struct{ ca, dn string }
	publishedOn := map[string][]publisher{} // template name -> CAs
	for _, ca := range buckets["enterprisecas"] {
		name := strings.Split(propStr(ca.Properties, "caname", "name"), "@")[0]
		// The SAN flag counts as read when the export says so (isuserspecifiessanenabledcollected,
		// or CARegistryData below). Older data with neither counts the property's presence.
		_, sanRead := ca.Properties["isuserspecifiessanenabled"]
		if v, ok := ca.Properties["isuserspecifiessanenabledcollected"]; ok {
			b, isBool := v.(bool)
			sanRead = isBool && b
		} else if ca.CARegistryData != nil {
			sanRead = false
		}
		objACL := fromBHACL(ca.Aces)
		entry := model.CertificateAuthority{
			ObjectGUID:          strings.ToUpper(ca.ObjectIdentifier),
			Name:                name,
			DN:                  propStr(ca.Properties, "distinguishedname"),
			DNSName:             propStr(ca.Properties, "dnshostname"),
			ArbitrarySANAllowed: propBool(ca.Properties, "isuserspecifiessanenabled"),
			RegistryCollected:   sanRead,
			EditFlagsCollected:  sanRead,
			ACEs:                objACL.ACEs,
			CASecurityACEs:      objACL.CASecurity,
			CASecurityCollected: bhCASecurityRead(ca.Properties, ca.CARegistryData != nil, objACL.CASecurity),
		}
		if rd := ca.CARegistryData; rd != nil {
			if rd.CASecurity.Collected {
				entry.CASecurityACEs = append(entry.CASecurityACEs, fromBHACL(rd.CASecurity.Data).CASecurity...)
				entry.CASecurityCollected = true
			}
			if rd.IsUserSpecifiesSanEnabled.Collected {
				entry.ArbitrarySANAllowed = rd.IsUserSpecifiesSanEnabled.Value
				entry.EditFlagsCollected = true
				entry.RegistryCollected = true
			}
		}
		if ca.EnabledCertTemplates != nil {
			data.PublishedTemplatesCollected = true
			for _, ref := range *ca.EnabledCertTemplates {
				tn := tmplNameByID[strings.ToUpper(ref.ObjectIdentifier)]
				if tn == "" {
					continue
				}
				entry.EnabledTemplates = append(entry.EnabledTemplates, tn)
				publishedOn[tn] = append(publishedOn[tn], publisher{name, entry.DN})
			}
		}
		data.CAs = append(data.CAs, entry)
		appendACL(entry.DN, "ca", bhACL{OwnerSID: objACL.OwnerSID})
	}
	for i := range data.CertTemplates {
		t := &data.CertTemplates[i]
		for _, p := range publishedOn[t.Name] {
			if adcs.SameForest(t.DN, p.dn) {
				t.PublishedOnCAs = append(t.PublishedOnCAs, p.ca)
			}
		}
	}

	// An export of other objects only, such as groups.json alone, names its domain on each of them.
	for _, kind := range []string{"groups", "gpos", "ous", "containers", "certtemplates", "enterprisecas", "rootcas", "aiacas", "ntauthstores", "issuancepolicies"} {
		for _, n := range buckets[kind] {
			if data.Domain != nil {
				break
			}
			ensureDomainFallback(data, propStr(n.Properties, "domain"), propStr(n.Properties, "domainsid"))
		}
	}
	if data.Domain == nil {
		return nil, fmt.Errorf("BloodHound archive/JSON contained no recognizable AD objects")
	}
	var missing []string
	for _, k := range []struct {
		name string
		n    int
	}{{"users", len(data.Accounts)}, {"computers", len(data.Computers) + len(data.DCs)}, {"groups", len(data.Groups)}} {
		if k.n == 0 {
			missing = append(missing, k.name)
		}
	}
	if len(missing) > 0 {
		cov.Notes = append(cov.Notes, "The import holds no "+strings.Join(missing, ", no ")+": upload the complete collection. Checks that need them are not evaluated.")
	}
	data.Coverage = cov
	acl.ResolveScanPrincipals(data)
	return data, nil
}

// fromBHACL maps BloodHound RightNames onto the access masks and object types the checks and the
// graph understand. Owns becomes the owner, ReadGMSAPassword a gMSA reader, and ManageCA /
// ManageCertificates / CA Enroll the CA's own security descriptor.
func fromBHACL(raw []bhRawACE) bhACL {
	out := bhACL{seen: map[string]bool{}}
	add := func(r bhRawACE, mask uint32, objType string) {
		key := fmt.Sprintf("%s|%x|%s|%v", r.PrincipalSID, mask, objType, r.IsInherited)
		if out.seen[key] {
			return
		}
		out.seen[key] = true
		out.ACEs = append(out.ACEs, model.ACE{
			PrincipalSID:  r.PrincipalSID,
			PrincipalType: r.PrincipalType,
			IsAllow:       true,
			AccessType:    "Allow",
			AccessMask:    mask,
			Rights:        []string{r.RightName},
			ObjectType:    objType,
			IsInherited:   r.IsInherited,
		})
	}
	for _, r := range raw {
		r.PrincipalSID = bhNormSID(r.PrincipalSID)
		if r.PrincipalSID == "" {
			continue
		}
		switch r.RightName {
		case "GenericAll":
			add(r, 0x10000000, "")
		case "WriteDacl":
			add(r, 0x40000, "")
		case "WriteOwner":
			add(r, 0x80000, "")
		case "GenericWrite":
			add(r, 0x40000000, "")
		case "AllExtendedRights":
			add(r, 0x100, "")
		case "Owns":
			out.OwnerSID = r.PrincipalSID
		case "GetChanges":
			add(r, 0x100, "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2")
		case "GetChangesAll":
			add(r, 0x100, "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2")
		case "DCSync":
			// A pre-computed DCSync right means both replication rights.
			add(r, 0x100, "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2")
			add(r, 0x100, "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2")
		case "GetChangesInFilteredSet", "SyncLAPSPassword":
			add(r, 0x100, "89e95b76-444d-4c62-991a-0facbeda640c")
		case "ForceChangePassword":
			add(r, 0x100, "00299570-246d-11d0-a768-00aa006e0529")
		case "Enroll":
			add(r, 0x100, "0e10c968-78fb-11d2-90d4-00c04f79dc55")
			// On an Enterprise CA, BloodHound's Enroll comes from the CA security descriptor.
			out.CASecurity = append(out.CASecurity, model.ACE{PrincipalSID: r.PrincipalSID, PrincipalType: r.PrincipalType, IsAllow: true, AccessType: "Allow", AccessMask: 0x200, Rights: []string{"Enroll"}})
		case "AutoEnroll":
			add(r, 0x100, "a05b8cc2-17bc-4802-a710-e7c15ab866a2")
		case "AddMember":
			add(r, 0x20, "bf9679c0-0de6-11d0-a285-00aa003049e2")
		case "AddSelf":
			add(r, 0x8, "bf9679c0-0de6-11d0-a285-00aa003049e2")
		case "AddKeyCredentialLink":
			add(r, 0x20, "5b47d60f-6090-40b2-9f37-2a4de88f3063")
		case "WriteAltSecurityIdentities":
			add(r, 0x20, "00fbf30c-91fe-11d1-aebc-0000f80367c1")
		case "WriteSPN":
			add(r, 0x20, "f3a64788-5306-11d1-a9c5-0000f80367c1")
		case "WriteAccountRestrictions", "AddAllowedToAct":
			add(r, 0x20, "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79")
		case "WriteGPLink":
			add(r, 0x20, "f30e3bbe-9ff0-11d1-b603-0000f80367c1")
		case "WritePKIEnrollmentFlag":
			add(r, 0x20, "d15ef7d8-f226-46db-ae79-b34e560bd12c")
		case "WritePKINameFlag":
			add(r, 0x20, "ea1dddc4-60ff-416e-8cc0-17cee534bce7")
		case "ReadLAPSPassword":
			// The LAPS password attribute's schema GUID differs per forest; record the right
			// by name so LAPS-read rules can still see it.
			add(r, 0x100, "ms-Mcs-AdmPwd")
		case "ReadGMSAPassword":
			out.GMSAReader = append(out.GMSAReader, r.PrincipalSID)
		case "ManageCA":
			out.CASecurity = append(out.CASecurity, model.ACE{PrincipalSID: r.PrincipalSID, PrincipalType: r.PrincipalType, IsAllow: true, AccessType: "Allow", AccessMask: 0x1, Rights: []string{"ManageCA"}})
		case "ManageCertificates":
			out.CASecurity = append(out.CASecurity, model.ACE{PrincipalSID: r.PrincipalSID, PrincipalType: r.PrincipalType, IsAllow: true, AccessType: "Allow", AccessMask: 0x2, Rights: []string{"ManageCertificates"}})
		case "WriteProperty":
			add(r, 0x20, "")
		}
	}
	return out
}

// bhCASecurityRead reports whether SharpHound read the CA's own security descriptor (the
// ManageCA / ManageCertificates rights ESC7 needs). An Enroll ACE alone proves nothing: the CA's
// AD object grants Enroll too. SharpHound says so in CARegistryData.CASecurity.Collected (handled
// by the caller) or the casecuritycollected property; older data with neither counts as read
// only when it carries a ManageCA or ManageCertificates right.
func bhCASecurityRead(props map[string]any, hasRegistryData bool, caSec []model.ACE) bool {
	if v, ok := props["casecuritycollected"]; ok {
		b, isBool := v.(bool)
		return isBool && b
	}
	if hasRegistryData {
		return false
	}
	for _, a := range caSec {
		if a.AccessMask&0x3 != 0 {
			return true
		}
	}
	return false
}

// applyBHHostExtras adds the host access that lives outside the computer objects: GPO-set
// local group members (GPOChanges on OUs and domains, as BloodHound's ParseGPOChanges reads
// them) and sessions from a separate sessions.json.
func applyBHHostExtras(data *model.ScanData, buckets map[string][]bhRawNode) (applied bool) {
	compIdx := map[string]int{}
	for i, c := range data.Computers {
		if c.SID != "" {
			compIdx[strings.ToUpper(c.SID)] = i
		}
	}
	dcIdx := map[string]int{}
	for i, dc := range data.DCs {
		if dc.SID != "" {
			dcIdx[strings.ToUpper(dc.SID)] = i
		}
	}
	apply := func(compSID string, f func(admins, rdp, psr, dcom, sess *[]string)) {
		key := strings.ToUpper(bhNormSID(compSID))
		if i, ok := compIdx[key]; ok {
			c := &data.Computers[i]
			f(&c.LocalAdmins, &c.CanRDP, &c.CanPSRemote, &c.ExecuteDCOM, &c.ActiveSessions)
		}
		if i, ok := dcIdx[key]; ok {
			dc := &data.DCs[i]
			f(&dc.LocalAdmins, &dc.CanRDP, &dc.CanPSRemote, &dc.ExecuteDCOM, &dc.ActiveSessions)
		}
	}
	for _, kind := range []string{"domains", "ous"} {
		for _, n := range buckets[kind] {
			gc := n.GPOChanges
			if gc == nil || len(gc.AffectedComputers) == 0 {
				continue
			}
			la, rdp, psr, dcom := extractBHIDs(gc.LocalAdmins), extractBHIDs(gc.RemoteDesktopUsers), extractBHIDs(gc.PSRemoteUsers), extractBHIDs(gc.DcomUsers)
			if len(la)+len(rdp)+len(psr)+len(dcom) == 0 {
				continue
			}
			for _, ac := range gc.AffectedComputers {
				apply(ac.ObjectIdentifier, func(a, r, p, d, _ *[]string) {
					*a = mergeIDs(*a, la)
					*r = mergeIDs(*r, rdp)
					*p = mergeIDs(*p, psr)
					*d = mergeIDs(*d, dcom)
				})
			}
			applied = true
		}
	}
	for _, s := range buckets["sessions"] {
		if s.ComputerSID == "" || s.UserSID == "" {
			continue
		}
		user := bhNormSID(s.UserSID)
		apply(s.ComputerSID, func(_, _, _, _, sess *[]string) { *sess = mergeIDs(*sess, []string{user}) })
		applied = true
	}
	return applied
}

// bhEnrollmentFlag rebuilds msPKI-Enrollment-Flag from BloodHound's properties: the numeric
// value when present, else the flag names SharpHound writes, plus nosecurityextension.
func bhEnrollmentFlag(p map[string]any) int64 {
	var f int64
	switch v := p["enrollmentflag"].(type) {
	case float64:
		f = int64(v)
	case string:
		names := map[string]int64{
			"INCLUDE_SYMMETRIC_ALGORITHMS": 0x1, "PEND_ALL_REQUESTS": 0x2, "PUBLISH_TO_KRA_CONTAINER": 0x4,
			"PUBLISH_TO_DS": 0x8, "AUTO_ENROLLMENT_CHECK_USER_DS_CERTIFICATE": 0x10, "AUTO_ENROLLMENT": 0x20,
			"PREVIOUS_APPROVAL_VALIDATE_REENROLLMENT": 0x40, "USER_INTERACTION_REQUIRED": 0x100,
			"REMOVE_INVALID_CERTIFICATE_FROM_PERSONAL_STORE": 0x400, "ALLOW_ENROLL_ON_BEHALF_OF": 0x800,
			"ADD_OCSP_NOCHECK": 0x1000, "ENABLE_KEY_REUSE_ON_NT_TOKEN_KEYSET_STORAGE_FULL": 0x2000,
			"NOREVOCATIONINFOINISSUEDCERTS": 0x4000, "INCLUDE_BASIC_CONSTRAINTS_FOR_EE_CERTS": 0x8000,
			"ALLOW_PREVIOUS_APPROVAL_KEYBASEDRENEWAL_VALIDATE_REENROLLMENT": 0x10000,
			"ISSUANCE_POLICIES_FROM_REQUEST":                                0x20000, "SKIP_AUTO_RENEWAL": 0x40000, "NO_SECURITY_EXTENSION": 0x80000,
		}
		for _, part := range strings.Split(v, ",") {
			f |= names[strings.ToUpper(strings.TrimSpace(part))]
		}
	}
	if propBool(p, "nosecurityextension") {
		f |= 0x80000
	}
	return f
}

func bhACLProtected(n bhRawNode) bool {
	if n.IsACLProtected != nil {
		return *n.IsACLProtected
	}
	return propBool(n.Properties, "isaclprotected")
}

// bhHostAccess is the host access SharpHound's LocalGroups / UserRights give for one computer.
type bhHostAccess struct {
	admins, rdp, psRemote, dcom []string
	collected                   bool
}

// bhLocalGroupAccess maps a computer's collected local groups onto AdminTo / CanRDP /
// CanPSRemote / ExecuteDCOM principals, the way BloodHound CE's PostLocalGroups and PostCanRDP do:
// the direct members of the local group (a local group nested in it is expanded), and for
// Remote Desktop Users only members that also hold SeRemoteInteractiveLogonRight when the user
// rights were collected and the group itself does not hold it.
func bhLocalGroupAccess(c bhRawNode) bhHostAccess {
	var out bhHostAccess
	bySID := map[string]bhLocalGroup{}
	for _, lg := range c.LocalGroups {
		if !lg.Collected {
			continue
		}
		out.collected = true
		bySID[strings.ToUpper(lg.ObjectIdentifier)] = lg
	}
	if !out.collected {
		return out
	}
	var members func(sid string, depth int, seen map[string]bool) []string
	members = func(sid string, depth int, seen map[string]bool) []string {
		lg, ok := bySID[strings.ToUpper(sid)]
		if !ok || depth > 8 || seen[strings.ToUpper(sid)] {
			return nil
		}
		seen[strings.ToUpper(sid)] = true
		var ids []string
		for _, r := range lg.Results {
			id := bhNormSID(strings.TrimSpace(r.ObjectIdentifier))
			if id == "" {
				continue
			}
			if _, nested := bySID[strings.ToUpper(id)]; nested || strings.EqualFold(r.ObjectType, "LocalGroup") {
				ids = append(ids, members(id, depth+1, seen)...)
				continue
			}
			if strings.EqualFold(r.ObjectType, "LocalUser") {
				continue // a local account is not a domain principal
			}
			ids = append(ids, id)
		}
		return ids
	}
	bySuffix := func(rid string) []string {
		for sid := range bySID {
			if strings.HasSuffix(sid, "-"+rid) {
				return mergeIDs(nil, members(sid, 0, map[string]bool{}))
			}
		}
		return nil
	}
	out.admins = bySuffix("544")
	out.psRemote = bySuffix("580")
	out.dcom = bySuffix("562")
	rdp := bySuffix("555")
	for _, ur := range c.UserRights {
		if !ur.Collected || !strings.EqualFold(ur.Privilege, "SeRemoteInteractiveLogonRight") {
			continue
		}
		holders := map[string]bool{}
		groupHolds := false
		for _, r := range ur.Results {
			id := strings.ToUpper(bhNormSID(r.ObjectIdentifier))
			holders[id] = true
			if strings.HasSuffix(id, "-555") || id == "S-1-5-32-555" {
				groupHolds = true
			}
		}
		if !groupHolds {
			var kept []string
			for _, m := range rdp {
				if holders[strings.ToUpper(m)] {
					kept = append(kept, m)
				}
			}
			rdp = kept
		}
	}
	out.rdp = rdp
	return out
}

// mergeIDs appends the IDs in add that a does not hold yet.
func mergeIDs(a, add []string) []string {
	seen := map[string]bool{}
	for _, x := range a {
		seen[strings.ToUpper(x)] = true
	}
	for _, x := range add {
		if x != "" && !seen[strings.ToUpper(x)] {
			seen[strings.ToUpper(x)] = true
			a = append(a, x)
		}
	}
	return a
}

func extractBHIDs(refs []bhPrincipalRef) []string {
	if len(refs) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, r := range refs {
		id := bhNormSID(strings.TrimSpace(r.ObjectIdentifier))
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

func extractBHSessions(groups ...[]bhSessionRef) []string {
	seen := map[string]bool{}
	var out []string
	for _, grp := range groups {
		for _, s := range grp {
			uid := bhNormSID(strings.TrimSpace(s.UserSID))
			if uid == "" || seen[uid] {
				continue
			}
			seen[uid] = true
			out = append(out, uid)
		}
	}
	return out
}

func inferBHTypeFromName(name string) string {
	low := strings.ToLower(name)
	for _, k := range []string{"users", "computers", "groups", "domains", "gpos", "ous", "containers", "certtemplates", "enterprisecas"} {
		if strings.Contains(low, k) {
			return k
		}
	}
	return ""
}

// domainInfoFor returns the collected domain an object belongs to, by its domain property or, failing
// that, its DN; the primary domain when neither names a collected domain.
func domainInfoFor(data *model.ScanData, domainName, dn string) *model.DomainInfo {
	name := strings.ToLower(strings.TrimSpace(domainName))
	if name == "" {
		name = strings.ToLower(dnToFQDN(dn))
	}
	if name != "" {
		if data.Domain != nil && strings.EqualFold(data.Domain.FQDN, name) {
			return data.Domain
		}
		for i := range data.ExtraDomains {
			if strings.EqualFold(data.ExtraDomains[i].FQDN, name) {
				return &data.ExtraDomains[i]
			}
		}
	}
	return data.Domain
}

func ensureDomainFallback(data *model.ScanData, domainName, domainSID string) {
	if data.Domain == nil && domainName != "" {
		data.Domain = &model.DomainInfo{FQDN: strings.ToLower(domainName), SID: domainSID}
	}
}

// dnToFQDN joins the DC parts of a DN ("CN=x,DC=corp,DC=local" -> "corp.local").
func dnToFQDN(dn string) string {
	var labels []string
	for _, part := range strings.Split(dn, ",") {
		if p := strings.TrimSpace(part); len(p) > 3 && strings.EqualFold(p[:3], "DC=") {
			labels = append(labels, p[3:])
		}
	}
	return strings.Join(labels, ".")
}

func fqdnToDN(fqdn string) string {
	parts := strings.Split(strings.ToLower(fqdn), ".")
	var dcs []string
	for _, p := range parts {
		if p != "" {
			dcs = append(dcs, "DC="+p)
		}
	}
	return strings.Join(dcs, ",")
}

func propStr(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			if s, ok2 := v.(string); ok2 && s != "" {
				return s
			}
		}
	}
	return ""
}

func propBool(m map[string]any, key string) bool {
	if v, ok := m[key]; ok {
		if b, ok2 := v.(bool); ok2 {
			return b
		}
	}
	return false
}

// dcRoleSuspected flags a computer that looks like a domain controller by hostname/OS so a
// partial or synthetic export (no isdc, no distinguishedname) doesn't silently report 0 DCs
// with no explanation. It never sets isDC itself: only a note, never an invented DC count.
func dcRoleSuspected(name, operatingSystem string) bool {
	short := strings.ToUpper(strings.TrimSuffix(strings.Split(name, ".")[0], "$"))
	if !strings.HasPrefix(short, "DC") {
		return false
	}
	rest := strings.TrimPrefix(short, "DC")
	for _, r := range rest {
		if r < '0' || r > '9' {
			return false
		}
	}
	return strings.Contains(strings.ToLower(operatingSystem), "server")
}

func propBoolDefault(m map[string]any, key string, def bool) bool {
	if v, ok := m[key]; ok {
		if b, ok2 := v.(bool); ok2 {
			return b
		}
	}
	return def
}

func propInt(m map[string]any, key string) int {
	if v, ok := m[key]; ok && v != nil {
		switch t := v.(type) {
		case float64:
			return int(t)
		case int:
			return t
		case string:
			var n int
			_, _ = fmt.Sscanf(t, "%d", &n)
			return n
		}
	}
	return 0
}

// bhCollectedAt is the newest logon in the data: BloodHound files carry no collection date, and the
// collecting account logged on that day. Password and creation dates do not count, as an old one
// says nothing about when it was read. A logon later than today is a wrong value; without any logon
// it is today.
func bhCollectedAt(buckets map[string][]bhRawNode, today time.Time) time.Time {
	var newest time.Time
	for _, nodes := range buckets {
		for _, n := range nodes {
			for _, key := range []string{"lastlogon", "lastlogontimestamp"} {
				if t := propUnixTime(n.Properties, key); t != nil && t.After(newest) && !t.After(today) {
					newest = *t
				}
			}
		}
	}
	if newest.IsZero() {
		return today
	}
	return newest
}

func propUnixTime(m map[string]any, key string) *time.Time {
	v := propInt(m, key)
	if v <= 0 {
		return nil
	}
	t := time.Unix(int64(v), 0).UTC()
	return &t
}

func propStrings(m map[string]any, key string) []string {
	raw, ok := m[key]
	if !ok || raw == nil {
		return nil
	}
	slice, ok := raw.([]any)
	if !ok {
		return nil
	}
	var out []string
	for _, item := range slice {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
