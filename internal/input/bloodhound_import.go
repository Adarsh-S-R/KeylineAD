package input

import (
	"archive/zip"
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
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
}

func (l *bhList[T]) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	if strings.HasPrefix(trimmed, "[") {
		return json.Unmarshal(data, &l.Items)
	}
	var wrapped struct {
		Results []T `json:"Results"`
	}
	if err := json.Unmarshal(data, &wrapped); err != nil {
		return err
	}
	l.Items = wrapped.Results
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
		TGTDelegationEnabled bool   `json:"TGTDelegationEnabled"`
		TrustDirection       string `json:"TrustDirection"`
		TrustType            string `json:"TrustType"`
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
	DCRegistryData *struct {
		CertificateMappingMethods *bhRegValue `json:"CertificateMappingMethods"`
		StrongCertBinding         *bhRegValue `json:"StrongCertificateBindingEnforcement"`
	} `json:"DCRegistryData"`
	// CARegistryData is SharpHound's read of the CA's registry: its own security descriptor
	// (ManageCA / ManageCertificates / Enroll) and the EDITF_ATTRIBUTESUBJECTALTNAME2 flag.
	CARegistryData *struct {
		CASecurity struct {
			Data      []bhRawACE `json:"Data"`
			Collected bool       `json:"Collected"`
		} `json:"CASecurity"`
		IsUserSpecifiesSanEnabled struct {
			Value     bool `json:"Value"`
			Collected bool `json:"Collected"`
		} `json:"IsUserSpecifiesSanEnabled"`
	} `json:"CARegistryData"`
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
	var totalBytes int64
	entryCount := 0
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || !strings.HasSuffix(strings.ToLower(f.Name), ".json") {
			continue
		}
		entryCount++
		if entryCount > maxBHEntries {
			return nil, fmt.Errorf("archive has more than %d JSON entries, refusing to import (possible resource-exhaustion attempt)", maxBHEntries)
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
}

func newBHAccumulator(opt ImportOptions) *bhAccumulator {
	return &bhAccumulator{opt: opt, buckets: map[string][]bhRawNode{}}
}

func (a *bhAccumulator) finish() (*model.ScanData, error) {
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

// bhEnvelope is one {meta, data} object: a SharpHound file, or one member of KeylineAD's
// multi-file map.
type bhEnvelope struct {
	name     string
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
		return nil // valid JSON that is not a BloodHound file (an array, a scalar): ignore it
	}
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
			if err := decodeBHArray(dec, top); err != nil {
				return a.broken(label, dec, err, a.envelopes(top, subs))
			}
		default:
			// KeylineAD's map format nests {"users.json": {meta, data}, ...}; anything else is
			// skipped without being kept in memory.
			sub := &bhEnvelope{name: key}
			isEnv, err := decodeBHNested(dec, sub)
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
		if s.hasData {
			out = append(out, s)
		}
	}
	return out
}

func (a *bhAccumulator) addEnvelope(file string, e *bhEnvelope) {
	if !e.hasData {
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
	a.sourceFiles = append(a.sourceFiles, model.SourceFile{Name: src, Type: kind, Records: len(e.items), Skipped: e.skipped})
	if e.skipped > 0 {
		a.parseIssues = append(a.parseIssues, fmt.Sprintf("%s: %d of %d record(s) did not match the expected schema and were skipped", src, e.skipped, e.skipped+len(e.items)))
	}
	// SharpHound and bloodhound.py write the record count in meta; fewer than that means records
	// went missing between the collector and here.
	if held := len(e.items) + e.skipped; e.hasMeta && e.meta.Count > 0 && e.meta.Count != held && e.brokenAt == "" {
		note := "the collection may be incomplete"
		if held > e.meta.Count {
			note = "records were added after collection; all of them were imported"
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

// decodeBHArray reads the "data" array one record at a time.
func decodeBHArray(dec *json.Decoder, e *bhEnvelope) error {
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
		var n bhRawNode
		if err := dec.Decode(&n); err != nil {
			if bhFatal(err) {
				return err
			}
			e.skipped++ // decoded past this record; keep going
			continue
		}
		e.items = append(e.items, n)
	}
	_, err = dec.Token() // ']'
	return err
}

// decodeBHNested reads the value of a top-level key that is not meta or data. It returns true
// when the value is a {meta, data} envelope (KeylineAD's multi-file map format).
func decodeBHNested(dec *json.Decoder, e *bhEnvelope) (bool, error) {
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
			if err := decodeBHArray(dec, e); err != nil {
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
	return e.hasData, err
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
	data := &model.ScanData{
		RunDate: time.Now().UTC(),
		Version: "bh-import",
	}
	now := time.Now()
	cov := &model.Coverage{Source: "bloodhound"}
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
			switch strings.ToLower(t.TrustDirection) {
			case "inbound", "1":
				dir = 1
			case "outbound", "2":
				dir = 2
			case "bidirectional", "3":
				dir = 3
			}
			attrs := 0
			switch strings.ToLower(t.TrustType) {
			case "parentchild", "crosslink", "treeroot", "shortcut":
				attrs |= 0x20 // WITHIN_FOREST
			case "forest":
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
			if t.TGTDelegationEnabled && attrs&0x20 == 0 {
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
			}
			if !primary {
				tr.SourceDomainSID = d.ObjectIdentifier
				tr.SourceDomain = strings.ToLower(fqdn)
			}
			data.Trusts = append(data.Trusts, tr)
		}
	}

	// Users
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
			} else if strings.HasPrefix(strings.ToUpper(short), "MSOL_") || strings.HasPrefix(strings.ToUpper(short), "AAD_") {
				info.EntraIDSyncDetected = true
				info.MSOnlineAccount = short
				data.Domain.EntraIDSyncDetected = true
				if data.Domain.MSOnlineAccount == "" {
					data.Domain.MSOnlineAccount = short
				}
			}
		}
	}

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
		data.Computers = append(data.Computers, comp)
		if c.ObjectIdentifier != "" {
			sidToDN[c.ObjectIdentifier] = dn
			sidToName[c.ObjectIdentifier] = short
			compHost[c.ObjectIdentifier] = strings.ToLower(name)
		}
		if isDC {
			// DC ACEs live on the DomainController; keep only the owner as an ObjectACL.
			appendACL(dn, "computer", bhACL{OwnerSID: objACL.OwnerSID})
		} else {
			appendACL(dn, "computer", objACL)
		}
		ensureDomainFallback(data, propStr(c.Properties, "domain"), propStr(c.Properties, "domainsid"))
	}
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
		_, hasSANProp := ca.Properties["isuserspecifiessanenabled"]
		objACL := fromBHACL(ca.Aces)
		entry := model.CertificateAuthority{
			ObjectGUID:          strings.ToUpper(ca.ObjectIdentifier),
			Name:                name,
			DN:                  propStr(ca.Properties, "distinguishedname"),
			DNSName:             propStr(ca.Properties, "dnshostname"),
			ArbitrarySANAllowed: propBool(ca.Properties, "isuserspecifiessanenabled"),
			RegistryCollected:   hasSANProp,
			EditFlagsCollected:  hasSANProp,
			ACEs:                objACL.ACEs,
			CASecurityACEs:      objACL.CASecurity,
			CASecurityCollected: len(objACL.CASecurity) > 0,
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

	if data.Domain == nil {
		return nil, fmt.Errorf("BloodHound archive/JSON contained no recognizable AD objects")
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
	if name == "" && dn != "" {
		var labels []string
		for _, part := range strings.Split(dn, ",") {
			if p := strings.TrimSpace(part); len(p) > 3 && strings.EqualFold(p[:3], "DC=") {
				labels = append(labels, p[3:])
			}
		}
		name = strings.ToLower(strings.Join(labels, "."))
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
