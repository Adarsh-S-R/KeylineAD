package collector

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf16"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// SysvolResult holds data extracted from SYSVOL.
type SysvolResult struct {
	GPOSettings     map[string]*GPOSettings // GUID → settings
	Cpasswords      []CpasswordFinding
	ScriptPasswords []ScriptPasswordFinding
	// PoliciesFound is true when the root held a Policies folder; GPOsFound counts GPO folders
	// that exist; FilesParsed counts policy files read. Errors lists files that failed to parse.
	PoliciesFound bool
	GPOsFound     int
	FilesParsed   int
	Errors        []string
	// OrphanFolders lists Policies\{GUID} folders with no GPO in AD; Listed is true when the
	// Policies folder could be listed.
	OrphanFolders []string
	Listed        bool
	// NetlogonListed is true when the domain folder's scripts folder (NETLOGON) was listed;
	// NetlogonScripts counts the scripts read there and NetlogonCredentials holds their
	// credential lines (File relative to NETLOGON).
	NetlogonListed      bool
	NetlogonScripts     int
	NetlogonCredentials []ScriptPasswordFinding
	// Gaps is what exists but could not be read. Errors holds files that were read but not parsed.
	Gaps SysvolGaps
}

type GPOSettings struct {
	GUID string
	// Found is true when the GPO's folder exists under Policies. GptTmplRead / RegistryPolRead
	// say which files were read; RegistryPolErr is set when Registry.pol was present but malformed.
	Found            bool
	GptTmplRead      bool
	RegistryPolRead  bool
	RegistryPolErr   string
	PasswordPolicy   *model.PasswordPolicy
	LockoutPolicy    *model.LockoutPolicy
	SecurityOptions  map[string]string // key → value from [Registry Values]
	PrivilegeRights  map[string][]string
	RestrictedGroups map[string][]string
	RegistryPol      map[string]RegistryPolEntry
	AuditPolicy      map[string]int
	AdvancedAudit    map[string]int
	// GPPLocalGroups are the host-access local-group items of Machine\Preferences\Groups\Groups.xml.
	GPPLocalGroups []model.GPOLocalGroup
}

type CpasswordFinding struct {
	File      string
	User      string
	Cpassword string
}

type ScriptPasswordFinding struct {
	File    string
	Line    string // redacted
	LineNum int
	Reason  string
}

type RegistryPolEntry struct {
	KeyPath   string
	ValueName string
	ValueType uint32
	Data      []byte
}

// WalkSYSVOL reads policy data from a local SYSVOL path (already mounted/copied).
// sysvolRoot is the SYSVOL\<domain> folder, the one that holds Policies (e.g. /mnt/sysvol/corp.local
// or the temp directory FetchSYSVOL wrote). Every path component is matched case-insensitively:
// Windows writes MACHINE/USER for the default policies and a Linux copy keeps that case.
// It fails when sysvolRoot has no Policies folder, so a wrong --sysvol path is never read as
// "SYSVOL collected, nothing configured".
func WalkSYSVOL(sysvolRoot string, gpos []model.GPO) (*SysvolResult, error) {
	return WalkSYSVOLAs(sysvolRoot, "", gpos)
}

// WalkSYSVOLAs is WalkSYSVOL for a local copy of SYSVOL: when displayRoot is set (for example
// \\corp.local\SYSVOL\corp.local), file names in findings and errors name the file under
// displayRoot instead of the local copy, which is deleted after the scan.
func WalkSYSVOLAs(sysvolRoot, displayRoot string, gpos []model.GPO) (*SysvolResult, error) {
	result, err := walkSYSVOL(sysvolRoot, gpos)
	if err != nil || displayRoot == "" {
		return result, err
	}
	for i := range result.Cpasswords {
		result.Cpasswords[i].File = sysvolDisplayPath(sysvolRoot, displayRoot, result.Cpasswords[i].File)
	}
	for i := range result.ScriptPasswords {
		result.ScriptPasswords[i].File = sysvolDisplayPath(sysvolRoot, displayRoot, result.ScriptPasswords[i].File)
	}
	for i, e := range result.Errors {
		result.Errors[i] = strings.ReplaceAll(e, sysvolRoot, displayRoot)
	}
	for _, s := range result.GPOSettings {
		if s.RegistryPolErr != "" {
			s.RegistryPolErr = strings.ReplaceAll(s.RegistryPolErr, sysvolRoot, displayRoot)
		}
	}
	return result, nil
}

// sysvolDisplayPath turns a path under the local root into the same path under displayRoot,
// with Windows separators. A path outside root is returned unchanged.
func sysvolDisplayPath(root, displayRoot, p string) string {
	rel, err := filepath.Rel(root, p)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return p
	}
	return strings.TrimRight(displayRoot, `\`) + `\` + strings.ReplaceAll(filepath.ToSlash(rel), "/", `\`)
}

func walkSYSVOL(sysvolRoot string, gpos []model.GPO) (*SysvolResult, error) {
	result := &SysvolResult{
		GPOSettings: map[string]*GPOSettings{},
	}
	policiesDir, ok := colResolveCI(sysvolRoot, "Policies")
	if !ok {
		return nil, fmt.Errorf("%s has no Policies folder (point --sysvol at SYSVOL\\<domain>, the folder that holds Policies)", sysvolRoot)
	}
	result.PoliciesFound = true

	gaps := &result.Gaps
	unread := func(kind sysvolKind, guid, p string, err error) {
		if rel, relErr := filepath.Rel(sysvolRoot, p); relErr == nil {
			p = filepath.ToSlash(rel)
		}
		gaps.miss(kind, guid)
		gaps.unread(p, err)
	}
	walkNetlogon(sysvolRoot, result, unread)

	if entries, err := os.ReadDir(policiesDir); err != nil {
		gaps.Listing = true
		unread(sysvolFolders, "", policiesDir, err)
	} else {
		known := map[string]bool{}
		for _, g := range gpos {
			known[strings.ToLower(strings.Trim(g.GUID, "{}"))] = true
		}
		var names []string
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			// A folder of no GPO in AD that the account may not open is no orphan: it is more
			// likely the folder of a GPO that AD hides from the account too.
			if dir := filepath.Join(policiesDir, e.Name()); guidDirRe.MatchString(e.Name()) && !known[strings.ToLower(strings.Trim(e.Name(), "{}"))] {
				if _, err := os.ReadDir(dir); err != nil && !sysvolMissing(err) {
					gaps.Listing = true
					unread(sysvolPolicy, e.Name(), dir, err)
					continue
				}
			}
			names = append(names, e.Name())
		}
		result.OrphanFolders = fgListOrphanFolders(names, known)
		result.Listed = true
	}

	for _, gpo := range gpos {
		guid := strings.Trim(gpo.GUID, "{}")
		settings := &GPOSettings{
			GUID:             guid,
			SecurityOptions:  map[string]string{},
			PrivilegeRights:  map[string][]string{},
			RestrictedGroups: map[string][]string{},
			RegistryPol:      map[string]RegistryPolEntry{},
			AuditPolicy:      map[string]int{},
			AdvancedAudit:    map[string]int{},
		}
		result.GPOSettings["{"+guid+"}"] = settings
		folder := "{" + guid + "}"
		// find looks a file of the GPO up; one that is there but cannot be reached is a gap.
		find := func(kind sysvolKind, dir string, parts ...string) (string, bool) {
			p, err := colFindCI(dir, parts...)
			if err != nil && !sysvolMissing(err) {
				unread(kind, folder, filepath.Join(append([]string{dir}, parts...)...), err)
			}
			return p, err == nil
		}
		gpoDir, err := colFindCI(policiesDir, folder)
		if err == nil {
			_, err = os.ReadDir(gpoDir)
		}
		if err != nil {
			// A folder missing from SYSVOL leaves the GPO's file-based settings uncollected, and
			// so does one that cannot be opened, but that one exists.
			if !sysvolMissing(err) {
				unread(sysvolPolicy, folder, filepath.Join(policiesDir, folder), err)
				gaps.folder(folder, gpoDir != "")
			}
			continue
		}
		settings.Found = true
		result.GPOsFound++

		// Machine GPT template: GptTmpl.inf
		if p, ok := find(sysvolPolicy, gpoDir, "Machine", "Microsoft", "Windows NT", "SecEdit", "GptTmpl.inf"); ok {
			if data, err := readFileUTF16(p); err != nil {
				unread(sysvolPolicy, folder, p, err)
			} else if err := parseGptTmpl(data, settings); err != nil {
				result.Errors = append(result.Errors, p+": "+err.Error())
			} else {
				settings.GptTmplRead = true
				result.FilesParsed++
			}
		}

		// Advanced audit policy
		if p, ok := find(sysvolPolicy, gpoDir, "Machine", "Microsoft", "Windows NT", "Audit", "audit.csv"); ok {
			if data, err := readFilePath(p); err == nil {
				parseAuditCSV(data, settings)
				result.FilesParsed++
			} else {
				unread(sysvolPolicy, folder, p, err)
			}
		}

		// Machine Registry.pol
		if p, ok := find(sysvolPolicy, gpoDir, "Machine", "Registry.pol"); ok {
			data, err := readFilePath(p)
			if err != nil {
				unread(sysvolPolicy, folder, p, err)
				settings.RegistryPolErr = fmt.Sprintf("%s: %s", p, sysvolErrText(err))
			} else if err = parseRegistryPol(data, settings); err != nil {
				settings.RegistryPolErr = fmt.Sprintf("%s: %v", p, err)
				settings.RegistryPol = map[string]RegistryPolEntry{}
				result.Errors = append(result.Errors, settings.RegistryPolErr)
			} else {
				settings.RegistryPolRead = true
				result.FilesParsed++
			}
		}

		// GPP XML files for cpassword, in both the computer and the user half of the GPO. The
		// computer half's Groups.xml also holds local groups (Local Users and Groups items in the
		// user half apply where the user logs on and are not modelled).
		for _, half := range []string{"Machine", "User"} {
			for _, f := range gppPasswordFiles {
				p, ok := find(sysvolPolicy, gpoDir, half, "Preferences", f[0], f[1])
				if !ok {
					continue
				}
				data, err := readFilePath(p)
				if err != nil {
					unread(sysvolPolicy, folder, p, err)
					continue
				}
				result.Cpasswords = append(result.Cpasswords, scanCpassword(p, data)...)
				result.FilesParsed++
				if half == "Machine" && f[1] == "Groups.xml" {
					if settings.GPPLocalGroups, err = fgParseGroupsXML(data); err != nil {
						result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", p, err))
					}
				}
			}
		}

		// Scripts for embedded passwords
		for _, half := range []string{"Machine", "User"} {
			dir, ok := find(sysvolScript, gpoDir, half, "Scripts")
			if !ok {
				continue
			}
			_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
				if err != nil {
					if !sysvolMissing(err) {
						unread(sysvolScript, folder, path, err)
					}
					return nil
				}
				if d.IsDir() || !isScriptFile(path) {
					return nil
				}
				if data, readErr := readFilePath(path); readErr == nil {
					result.ScriptPasswords = append(result.ScriptPasswords, scanScriptPasswords(path, decodeScript(data))...)
				} else if !sysvolMissing(readErr) {
					unread(sysvolScript, folder, path, readErr)
				}
				return nil
			})
		}
	}

	return result, nil
}

// gppPasswordFiles are the Group Policy Preferences files that can carry a cpassword
// (folder, file), present under both Machine\Preferences and User\Preferences.
var gppPasswordFiles = [][2]string{
	{"Groups", "Groups.xml"},
	{"Services", "Services.xml"},
	{"ScheduledTasks", "ScheduledTasks.xml"},
	{"DataSources", "DataSources.xml"},
	{"Drives", "Drives.xml"},
	{"Printers", "Printers.xml"},
}

// colResolveCI is colFindCI for callers that need not know why a path is not there.
func colResolveCI(root string, parts ...string) (string, bool) {
	p, err := colFindCI(root, parts...)
	return p, err == nil
}

// colFindCI joins parts under root, matching each component case-insensitively when the
// exact name does not exist. The error is os.ErrNotExist when a component is missing, else why the
// path could not be followed.
func colFindCI(root string, parts ...string) (string, error) {
	cur := root
	if _, err := os.Stat(cur); err != nil {
		return "", err
	}
	for _, part := range parts {
		exact := filepath.Join(cur, part)
		if _, err := os.Lstat(exact); err == nil {
			cur = exact
			continue
		}
		entries, err := os.ReadDir(cur)
		if err != nil {
			return "", err
		}
		found := ""
		for _, e := range entries {
			if strings.EqualFold(e.Name(), part) {
				found = e.Name()
				break
			}
		}
		if found == "" {
			return "", os.ErrNotExist
		}
		cur = filepath.Join(cur, found)
	}
	return cur, nil
}

// ResolveSysvolRoot validates a --sysvol path. It accepts SYSVOL\<domain> (the folder that holds
// Policies) and, for convenience, the SYSVOL share root or a parent holding a <domain> folder.
func ResolveSysvolRoot(path, domain string) (string, error) {
	if _, ok := colResolveCI(path, "Policies"); ok {
		return path, nil
	}
	if domain != "" {
		if d, ok := colResolveCI(path, domain); ok {
			if _, ok := colResolveCI(d, "Policies"); ok {
				return d, nil
			}
		}
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return "", fmt.Errorf("--sysvol %s: %w", path, err)
	}
	var cands []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if _, ok := colResolveCI(filepath.Join(path, e.Name()), "Policies"); ok {
			cands = append(cands, filepath.Join(path, e.Name()))
		}
	}
	if len(cands) == 1 {
		return cands[0], nil
	}
	return "", fmt.Errorf("--sysvol %s has no Policies folder; point it at SYSVOL\\<domain>", path)
}

// ApplyToGPOs updates GPO structs with parsed SYSVOL settings. A GPO whose folder was not
// found in SYSVOL keeps nil file-based settings (not collected), and so does one whose folder
// could not be opened, which is not reported as missing. RegistrySettings is a non-nil
// map (possibly empty: the GPO sets no registry policy) only when the GPO folder was read and
// Registry.pol, if present, parsed cleanly; a malformed Registry.pol leaves it nil.
func ApplyToGPOs(gpos []model.GPO, result *SysvolResult) []model.GPO {
	for i, gpo := range gpos {
		settings, ok := result.GPOSettings["{"+strings.Trim(gpo.GUID, "{}")+"}"]
		if ok {
			found := settings.Found
			gpos[i].SysvolFolderFound = &found
			if exists, unread := result.Gaps.Folders[strings.ToLower("{"+strings.Trim(gpo.GUID, "{}")+"}")]; unread {
				gpos[i].SysvolFolderFound = nil
				if exists {
					gpos[i].SysvolFolderFound = &exists
				}
			}
		}
		if !ok || !settings.Found {
			continue
		}
		gpos[i].LocalGroups = append(fgRestrictedLocalGroups(settings.RestrictedGroups), settings.GPPLocalGroups...)
		gpos[i].LocalGroupsCollected = true
		gpos[i].PasswordPolicy = settings.PasswordPolicy
		gpos[i].LockoutPolicy = settings.LockoutPolicy
		gpos[i].SecurityOptions = settings.SecurityOptions
		gpos[i].PrivilegeRights = settings.PrivilegeRights
		gpos[i].RestrictedGroups = settings.RestrictedGroups
		gpos[i].AuditPolicy = settings.AuditPolicy
		gpos[i].AdvancedAudit = settings.AdvancedAudit
		guidTag := strings.ToLower("{" + strings.Trim(gpo.GUID, "{}") + "}")
		gpos[i].HasCpassword = false
		for _, f := range result.Cpasswords {
			if strings.Contains(strings.ToLower(f.File), guidTag) {
				gpos[i].HasCpassword = true
				gpos[i].OrphanedGPPPasswordFiles = append(gpos[i].OrphanedGPPPasswordFiles, f.File)
			}
		}
		for _, f := range result.ScriptPasswords {
			if strings.Contains(strings.ToLower(f.File), guidTag) {
				gpos[i].SysvolScriptPasswordFiles = append(gpos[i].SysvolScriptPasswordFiles, f.File)
			}
		}

		// LDAP signing from [Registry Values]
		if v, ok := colSecOption(settings.SecurityOptions, `MACHINE\System\CurrentControlSet\Services\NTDS\Parameters\LDAPServerIntegrity`); ok {
			switch v {
			case "4,2":
				gpos[i].LDAPServerIntegrity = 2
			case "4,1":
				gpos[i].LDAPServerIntegrity = 1
			}
		}
		if v, ok := colSecOption(settings.SecurityOptions, `MACHINE\System\CurrentControlSet\Services\LanmanServer\Parameters\RequireSecuritySignature`); ok && v == "4,1" {
			gpos[i].SMBSigningRequired = true
		}

		if settings.RegistryPolErr != "" {
			continue // malformed Registry.pol: leave RegistrySettings nil (not collected)
		}
		// registry.pol entries, keyed "keypath\\valuename" lowercased (no hive prefix)
		gpos[i].RegistrySettings = map[string]interface{}{}
		for k, e := range settings.RegistryPol {
			if strings.HasPrefix(e.ValueName, "**") {
				continue // **del.X / **delvals. / **DeleteKeys markers, not values
			}
			val, ok := colRegValue(e)
			if !ok {
				continue
			}
			gpos[i].RegistrySettings[strings.ToLower(k)] = val
		}
		if v, ok := gpos[i].RegistrySettings["system\\currentcontrolset\\services\\lanmanserver\\parameters\\requiresecuritysignature"].(uint32); ok && v == 1 {
			gpos[i].SMBSigningRequired = true
		}
	}
	return gpos
}

// colSecOption looks up a GptTmpl.inf [Registry Values] key case-insensitively.
func colSecOption(m map[string]string, key string) (string, bool) {
	if v, ok := m[key]; ok {
		return v, true
	}
	for k, v := range m {
		if strings.EqualFold(k, key) {
			return v, true
		}
	}
	return "", false
}

// colRegValue converts a Registry.pol value to the Go type checks read: uint32 for DWORD,
// uint64 for QWORD, string for SZ/EXPAND_SZ, []string for MULTI_SZ, []byte for BINARY.
func colRegValue(e RegistryPolEntry) (interface{}, bool) {
	switch e.ValueType {
	case regPolDword:
		if len(e.Data) >= 4 {
			return binary.LittleEndian.Uint32(e.Data), true
		}
	case regPolDwordBE:
		if len(e.Data) >= 4 {
			return binary.BigEndian.Uint32(e.Data), true
		}
	case regPolQword:
		if len(e.Data) >= 8 {
			return binary.LittleEndian.Uint64(e.Data), true
		}
	case regPolSZ, regPolExpandSZ:
		return strings.TrimRight(utf16LEToString(e.Data[:len(e.Data)&^1]), "\x00"), true
	case regPolMultiSZ:
		var out []string
		for _, part := range strings.Split(utf16LEToString(e.Data[:len(e.Data)&^1]), "\x00") {
			if part != "" {
				out = append(out, part)
			}
		}
		return out, true
	case regPolBinary:
		return append([]byte(nil), e.Data...), true
	}
	return nil, false
}

// GptTmpl.inf parser. A [Privilege Rights] or [Group Membership] line lists every SID on one
// line and can pass bufio's 64 KB default, which used to end the parse there silently; lines up
// to the whole file are read now (the file itself is size-capped when read). It returns the
// scanner's error, if any, so the caller does not count the file as read.
func parseGptTmpl(data []byte, s *GPOSettings) error {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 64*1024), len(data)+1)
	var section string
	pp := &model.PasswordPolicy{}
	lp := &model.LockoutPolicy{}
	hasPP, hasLP := false, false

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(strings.Trim(line, "[]"))
			continue
		}

		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])

		switch section {
		case "system access":
			switch strings.ToLower(key) {
			case "minimumpasswordlength":
				pp.MinLength = parseInt(val)
				hasPP = true
			case "minimumpasswordage":
				pp.MinAge = parseInt(val)
				hasPP = true
			case "passwordhistorysize":
				pp.HistoryCount = parseInt(val)
				hasPP = true
			case "passwordcomplexity":
				pp.ComplexityEnabled = val == "1"
				hasPP = true
			case "cleartextpassword":
				pp.ReversibleEncryption = val == "1"
				hasPP = true
			case "maximumpasswordage":
				// -1 (and 0) mean passwords never expire.
				if n := colParseSignedInt(val); n > 0 {
					pp.MaxAge = n
				} else {
					pp.MaxAge, pp.NeverExpires = 0, true
				}
				hasPP = true
			case "lockoutbadcount":
				lp.Threshold = parseInt(val)
				hasLP = true
			case "lockoutduration":
				// -1 means locked until an administrator unlocks the account.
				if n := colParseSignedInt(val); n >= 0 {
					lp.Duration = n
				} else {
					lp.Duration, lp.UntilAdminUnlock = 0, true
				}
				hasLP = true
			case "resetlockoutcount":
				lp.ObservationWindow = parseInt(val)
				hasLP = true
			}
		case "event audit":
			s.AuditPolicy[key] = parseInt(val)
		case "registry values":
			s.SecurityOptions[key] = val
		case "privilege rights":
			members := strings.Split(val, ",")
			s.PrivilegeRights[key] = members
		case "group membership":
			// "X__Members =" (empty) means "no members", so empty items are dropped.
			members := []string{}
			for _, m := range strings.Split(val, ",") {
				if m = strings.TrimSpace(m); m != "" {
					members = append(members, m)
				}
			}
			s.RestrictedGroups[key] = members
		}
	}
	if hasPP {
		s.PasswordPolicy = pp
	}
	if hasLP {
		s.LockoutPolicy = lp
	}
	return scanner.Err()
}

// Registry.pol parser (PReg format, see "Registry Policy File Format" in the Group Policy docs):
// an 8-byte header "PReg" + version 1, then records
//
//	[key;valuename;type;size;data]
//
// where every delimiter and both strings are UTF-16LE (strings NUL-terminated), type and size are
// little-endian DWORDs and data is size raw bytes.
var regPolMagic = []byte{0x50, 0x52, 0x65, 0x67, 0x01, 0x00, 0x00, 0x00}

const (
	regPolSZ       = 1
	regPolExpandSZ = 2
	regPolBinary   = 3
	regPolDword    = 4
	regPolDwordBE  = 5
	regPolMultiSZ  = 7
	regPolQword    = 11
)

// parseRegistryPol parses a Registry.pol file into s.RegistryPol. It returns an error on a bad
// header or a truncated/malformed record; the caller then treats the file as not collected.
func parseRegistryPol(data []byte, s *GPOSettings) error {
	if len(data) < 8 || !bytes.Equal(data[:8], regPolMagic) {
		return errors.New("not a PReg file (bad header)")
	}
	pos := 8
	expect := func(ch byte) error {
		if pos+2 > len(data) || data[pos] != ch || data[pos+1] != 0 {
			return fmt.Errorf("expected %q at offset %d", ch, pos)
		}
		pos += 2
		return nil
	}
	readStr := func() (string, error) {
		start := pos
		for {
			if pos+2 > len(data) {
				return "", fmt.Errorf("unterminated string at offset %d", start)
			}
			if data[pos] == 0 && data[pos+1] == 0 {
				str := utf16LEToString(data[start:pos])
				pos += 2
				return str, nil
			}
			pos += 2
		}
	}
	readU32 := func() (uint32, error) {
		if pos+4 > len(data) {
			return 0, fmt.Errorf("truncated DWORD at offset %d", pos)
		}
		v := binary.LittleEndian.Uint32(data[pos:])
		pos += 4
		return v, nil
	}
	parsed := map[string]RegistryPolEntry{}
	for pos < len(data) {
		if err := expect('['); err != nil {
			return err
		}
		key, err := readStr()
		if err != nil {
			return err
		}
		if err := expect(';'); err != nil {
			return err
		}
		name, err := readStr()
		if err != nil {
			return err
		}
		if err := expect(';'); err != nil {
			return err
		}
		typ, err := readU32()
		if err != nil {
			return err
		}
		if err := expect(';'); err != nil {
			return err
		}
		size, err := readU32()
		if err != nil {
			return err
		}
		if err := expect(';'); err != nil {
			return err
		}
		if uint64(size) > uint64(len(data)-pos) {
			return fmt.Errorf("value %s\\%s: size %d past end of file", key, name, size)
		}
		val := append([]byte(nil), data[pos:pos+int(size)]...)
		pos += int(size)
		if err := expect(']'); err != nil {
			return err
		}
		parsed[key+"\\"+name] = RegistryPolEntry{KeyPath: key, ValueName: name, ValueType: typ, Data: val}
	}
	for k, v := range parsed {
		s.RegistryPol[k] = v
	}
	return nil
}

// GPP cpassword scanner. Each cpassword is paired with the account named on the same element
// (userName for users/drives/data sources, runAs for scheduled tasks, accountName for services).
var cpassTagRe = regexp.MustCompile(`(?is)<[A-Za-z][^<>]*?\bcpassword\s*=\s*"([^"]+)"[^<>]*>`)
var gppUserAttrRe = regexp.MustCompile(`(?i)\b(?:userName|runAs|accountName|username)\s*=\s*"([^"]*)"`)

func scanCpassword(file string, data []byte) []CpasswordFinding {
	var findings []CpasswordFinding
	content := string(decodeUTF16(data))
	for _, m := range cpassTagRe.FindAllStringSubmatch(content, -1) {
		user := ""
		for _, um := range gppUserAttrRe.FindAllStringSubmatch(m[0], -1) {
			if um[1] != "" {
				user = um[1]
				break
			}
		}
		findings = append(findings, CpasswordFinding{
			File:      file,
			User:      user,
			Cpassword: m[1],
		})
	}
	return findings
}

// Script password scanner: one finding per line that holds a literal credential (see
// model.ScriptLineCredential); the line itself is not stored.
func scanScriptPasswords(file, content string) []ScriptPasswordFinding {
	var findings []ScriptPasswordFinding
	for i, line := range strings.Split(content, "\n") {
		if reason, secret, ok := model.ScriptLineCredential(line); ok {
			findings = append(findings, ScriptPasswordFinding{
				File:    file,
				Line:    model.MaskSecret(secret),
				LineNum: i + 1,
				Reason:  reason,
			})
		}
	}
	return findings
}

// scriptExts are the logon/startup script types Windows runs from NETLOGON or a GPO.
var scriptExts = map[string]bool{".bat": true, ".cmd": true, ".ps1": true, ".psm1": true, ".vbs": true, ".kix": true, ".wsf": true, ".js": true}

func isScriptFile(name string) bool { return scriptExts[strings.ToLower(filepath.Ext(name))] }

// decodeScript turns a script's bytes into text: UTF-16 with a BOM (PowerShell ISE and Notepad
// save that way) is converted, anything else is read as is.
func decodeScript(b []byte) string {
	if len(b) >= 2 && ((b[0] == 0xFF && b[1] == 0xFE) || (b[0] == 0xFE && b[1] == 0xFF)) {
		be := b[0] == 0xFE
		u := make([]uint16, 0, len(b)/2)
		for i := 2; i+1 < len(b); i += 2 {
			if be {
				u = append(u, uint16(b[i])<<8|uint16(b[i+1]))
			} else {
				u = append(u, uint16(b[i+1])<<8|uint16(b[i]))
			}
		}
		return string(utf16.Decode(u))
	}
	return strings.TrimPrefix(string(b), "\uFEFF")
}

// netlogonMaxDepth and netlogonMaxScripts bound the NETLOGON walk on shares that hold software
// installers or user folders. What lies beyond is recorded as not read.
const (
	netlogonMaxDepth   = 6
	netlogonMaxScripts = 5000
)

func folderLimit(levels int) string { return fmt.Sprintf("kad reads %d folder levels", levels) }

// walkNetlogon reads the logon scripts in SYSVOL\<domain>\scripts (shared as NETLOGON).
func walkNetlogon(sysvolRoot string, result *SysvolResult, unread func(kind sysvolKind, guid, p string, err error)) {
	dir, err := colFindCI(sysvolRoot, "scripts")
	if err == nil {
		_, err = os.ReadDir(dir)
	}
	if err != nil {
		if !sysvolMissing(err) {
			unread(sysvolNetlogon, "", filepath.Join(sysvolRoot, "scripts"), err)
		}
		return
	}
	result.NetlogonListed = true
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if !sysvolMissing(err) {
				unread(sysvolNetlogon, "", p, err)
			}
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		if d.IsDir() {
			if rel != "." && strings.Count(filepath.ToSlash(rel), "/") >= netlogonMaxDepth {
				entries, _ := os.ReadDir(p)
				if slices.ContainsFunc(entries, func(e fs.DirEntry) bool { return e.IsDir() || isScriptFile(e.Name()) }) {
					result.Gaps.beyond(sysvolNetlogon, "scripts/"+filepath.ToSlash(rel), folderLimit(netlogonMaxDepth))
				}
				return filepath.SkipDir
			}
			return nil
		}
		if !isScriptFile(p) {
			return nil
		}
		if result.NetlogonScripts >= netlogonMaxScripts {
			result.Gaps.beyond(sysvolNetlogon, "scripts/"+filepath.ToSlash(rel), fmt.Sprintf("kad reads %d scripts", netlogonMaxScripts))
			return filepath.SkipAll
		}
		data, readErr := readFilePath(p)
		if readErr != nil {
			if !sysvolMissing(readErr) {
				unread(sysvolNetlogon, "", p, readErr)
			}
			return nil
		}
		result.NetlogonScripts++
		for _, f := range scanScriptPasswords(filepath.ToSlash(rel), decodeScript(data)) {
			result.NetlogonCredentials = append(result.NetlogonCredentials, f)
		}
		return nil
	})
}

// File helpers

// readFilePath reads a whole SYSVOL file (at most maxSysvolFile bytes) and closes it. A missing
// or unreadable file is an error, never an empty file.
func readFilePath(path string) ([]byte, error) {
	f, err := defaultOpen(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxSysvolFile+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if len(data) > maxSysvolFile {
		return nil, errSysvolFileSize
	}
	return data, nil
}

var defaultOpen = sysvolOpenFile

// readFileUTF16 reads a file and decodes UTF-16 LE (Windows INF files).
func readFileUTF16(path string) ([]byte, error) {
	raw, err := readFilePath(path)
	if err != nil {
		return nil, err
	}
	return decodeUTF16(raw), nil
}

// decodeUTF16 converts UTF-16LE (BOM or NUL-interleaved ASCII) to UTF-8 and passes other encodings through.
func decodeUTF16(b []byte) []byte {
	bom := len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE
	if !bom && !(len(b) >= 2 && b[0] != 0 && b[1] == 0) {
		return bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	}
	if bom {
		b = b[2:]
	}
	return []byte(utf16LEToString(b[:len(b)&^1]))
}

func utf16LEToString(b []byte) string {
	if len(b)%2 != 0 {
		return string(b)
	}
	u16 := make([]uint16, len(b)/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(b[i*2:])
	}
	runes := utf16.Decode(u16)
	return string(runes)
}

func parseInt(s string) int {
	n := 0
	for _, c := range s {
		if c >= '0' && c <= '9' {
			n = n*10 + int(c-'0')
		} else {
			break
		}
	}
	return n
}

// auditSubcategories names, by GUID, the subcategories that rules read: audit.csv holds the name in
// the language of the computer it was edited on, the GUID is the same everywhere.
var auditSubcategories = map[string]string{
	"0cce9215-69ae-11d9-bed3-505054503030": "Audit Logon",
	"0cce923b-69ae-11d9-bed3-505054503030": "Audit Directory Service Access",
	"0cce923c-69ae-11d9-bed3-505054503030": "Audit Directory Service Changes",
	"0cce923f-69ae-11d9-bed3-505054503030": "Audit Credential Validation",
}

// parseAuditCSV reads Advanced Audit Policy rows: Machine Name,Policy Target,Subcategory,GUID,Inclusion,Exclusion,Setting Value.
func parseAuditCSV(data []byte, s *GPOSettings) {
	text := strings.ReplaceAll(string(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))), "\r", "")
	for i, line := range strings.Split(text, "\n") {
		f := strings.Split(line, ",")
		if i == 0 || len(f) < 7 {
			continue
		}
		name := strings.TrimSpace(f[2])
		if n := auditSubcategories[strings.ToLower(strings.Trim(strings.TrimSpace(f[3]), "{}"))]; n != "" {
			name = n
		}
		s.AdvancedAudit[name] = parseInt(strings.TrimSpace(f[6]))
	}
}

// colParseSignedInt parses a GptTmpl integer that may be negative (-1 = never/forever).
func colParseSignedInt(s string) int {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "-") {
		return -parseInt(s[1:])
	}
	return parseInt(s)
}
