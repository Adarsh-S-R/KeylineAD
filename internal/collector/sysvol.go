package collector

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf16"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// SysvolResult holds data extracted from SYSVOL.
type SysvolResult struct {
	GPOSettings     map[string]*GPOSettings // GUID → settings
	Cpasswords      []CpasswordFinding
	ScriptPasswords []ScriptPasswordFinding
}

type GPOSettings struct {
	GUID             string
	PasswordPolicy   *model.PasswordPolicy
	LockoutPolicy    *model.LockoutPolicy
	SecurityOptions  map[string]string // key → value from [Registry Values]
	PrivilegeRights  map[string][]string
	RestrictedGroups map[string][]string
	RegistryPol      map[string]RegistryPolEntry
	AuditPolicy      map[string]int
	AdvancedAudit    map[string]int
}

type CpasswordFinding struct {
	File      string
	User      string
	Cpassword string
}

type ScriptPasswordFinding struct {
	File    string
	Line    string
	LineNum int
}

type RegistryPolEntry struct {
	KeyPath   string
	ValueName string
	ValueType uint32
	Data      []byte
}

// WalkSYSVOL reads policy data from a local SYSVOL path (already mounted/copied).
// sysvolRoot is e.g. /mnt/sysvol/DOMAIN or a temp directory.
func WalkSYSVOL(sysvolRoot string, gpos []model.GPO) (*SysvolResult, error) {
	result := &SysvolResult{
		GPOSettings: map[string]*GPOSettings{},
	}

	pwdPatterns := []*regexp.Regexp{
		regexp.MustCompile(`(?i)(password|passwd|pwd)\s*=\s*\S+`),
		regexp.MustCompile(`(?i)net\s+use\s+.*\s+/[Pp]:`),
		regexp.MustCompile(`(?i)-[Pp]assword\s+\S+`),
		regexp.MustCompile(`(?i)ConvertTo-SecureString\s+['"][^'"]+['"]`),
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

		// Machine GPT template: GptTmpl.inf
		gptPath := filepath.Join(sysvolRoot, "Policies", "{"+guid+"}", "Machine", "Microsoft", "Windows NT", "SecEdit", "GptTmpl.inf")
		if data, err := readFileUTF16(gptPath); err == nil {
			parseGptTmpl(data, settings)
		}

		// Advanced audit policy
		auditPath := filepath.Join(sysvolRoot, "Policies", "{"+guid+"}", "Machine", "Microsoft", "Windows NT", "Audit", "audit.csv")
		if data, err := readFilePath(auditPath); err == nil {
			parseAuditCSV(data, settings)
		}

		// Machine registry.pol
		regPolPath := filepath.Join(sysvolRoot, "Policies", "{"+guid+"}", "Machine", "Registry.pol")
		if data, err := readFilePath(regPolPath); err == nil {
			parseRegistryPol(data, settings)
		}

		// GPP XML files for cpassword
		gppBase := filepath.Join(sysvolRoot, "Policies", "{"+guid+"}", "Machine", "Preferences")
		gppFiles := []string{
			filepath.Join(gppBase, "Groups", "Groups.xml"),
			filepath.Join(gppBase, "Services", "Services.xml"),
			filepath.Join(gppBase, "ScheduledTasks", "ScheduledTasks.xml"),
			filepath.Join(gppBase, "DataSources", "DataSources.xml"),
			filepath.Join(gppBase, "Drives", "Drives.xml"),
			filepath.Join(gppBase, "Printers", "Printers.xml"),
		}
		for _, f := range gppFiles {
			if data, err := readFilePath(f); err == nil {
				findings := scanCpassword(f, data)
				result.Cpasswords = append(result.Cpasswords, findings...)
			}
		}

		// Scripts for embedded passwords
		scriptDirs := []string{
			filepath.Join(sysvolRoot, "Policies", "{"+guid+"}", "Machine", "Scripts"),
			filepath.Join(sysvolRoot, "Policies", "{"+guid+"}", "User", "Scripts"),
		}
		for _, dir := range scriptDirs {
			filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					return nil
				}
				ext := strings.ToLower(filepath.Ext(path))
				if ext == ".bat" || ext == ".cmd" || ext == ".ps1" || ext == ".vbs" {
					if data, readErr := readFilePath(path); readErr == nil {
						findings := scanScriptPasswords(path, string(data), pwdPatterns)
						result.ScriptPasswords = append(result.ScriptPasswords, findings...)
					}
				}
				return nil
			})
		}

		result.GPOSettings["{"+guid+"}"] = settings
	}

	return result, nil
}

// ApplyToGPOs updates GPO structs with parsed SYSVOL settings.
func ApplyToGPOs(gpos []model.GPO, result *SysvolResult) []model.GPO {
	for i, gpo := range gpos {
		settings, ok := result.GPOSettings["{"+strings.Trim(gpo.GUID, "{}")+"}"]
		if !ok {
			continue
		}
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
		if v, ok := settings.SecurityOptions["MACHINE\\System\\CurrentControlSet\\Services\\NTDS\\Parameters\\LDAPServerIntegrity"]; ok {
			switch v {
			case "4,2":
				gpos[i].LDAPServerIntegrity = 2
			case "4,1":
				gpos[i].LDAPServerIntegrity = 1
			}
		}

		// registry.pol entries, keyed "keypath\\valuename" lowercased (no hive prefix)
		gpos[i].RegistrySettings = map[string]interface{}{}
		for k, e := range settings.RegistryPol {
			var val interface{}
			switch {
			case e.ValueType == 4 && len(e.Data) >= 4:
				val = binary.LittleEndian.Uint32(e.Data)
			case e.ValueType == 1 || e.ValueType == 2:
				val = strings.TrimRight(utf16LEToString(e.Data), "\x00")
			default:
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

// GptTmpl.inf parser
func parseGptTmpl(data []byte, s *GPOSettings) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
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
			case "passwordhistorysize":
				pp.HistoryCount = parseInt(val)
				hasPP = true
			case "passwordcomplexity":
				pp.ComplexityEnabled = val == "1"
				hasPP = true
			case "clearTextPassword":
				pp.ReversibleEncryption = val == "1"
				hasPP = true
			case "maximumpasswordage":
				pp.MaxAge = parseInt(val)
				hasPP = true
			case "lockoutbadcount":
				lp.Threshold = parseInt(val)
				hasLP = true
			case "lockoutduration":
				lp.Duration = parseInt(val)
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
			members := strings.Split(val, ",")
			s.RestrictedGroups[key] = members
		}
	}
	if hasPP {
		s.PasswordPolicy = pp
	}
	if hasLP {
		s.LockoutPolicy = lp
	}
}

// Registry.pol parser
var regPolMagic = []byte{0x50, 0x52, 0x65, 0x67, 0x01, 0x00, 0x00, 0x00}

func parseRegistryPol(data []byte, s *GPOSettings) {
	if len(data) < 8 || !bytes.Equal(data[:8], regPolMagic) {
		return
	}
	pos := 8
	for pos < len(data)-4 {
		if data[pos] != '[' {
			pos++
			continue
		}
		pos++ // skip '['
		end := bytes.IndexByte(data[pos:], ']')
		if end < 0 {
			break
		}
		record := data[pos : pos+end]
		pos += end + 1

		// Record: keyPath\0valueName\0type(4)\0size(4)\0data
		parts := bytes.Split(record, []byte{0x00, 0x00, 0x3B, 0x00}) // \0;\0 separator in UTF-16
		if len(parts) < 5 {
			// Try simple null separation
			fields := bytes.SplitN(record, []byte{0x00, 0x00}, 5)
			if len(fields) < 2 {
				continue
			}
			keyPath := utf16LEToString(fields[0])
			valueName := utf16LEToString(fields[1])
			if keyPath != "" && valueName != "" {
				s.RegistryPol[keyPath+"\\"+valueName] = RegistryPolEntry{
					KeyPath:   keyPath,
					ValueName: valueName,
				}
			}
			continue
		}
		_ = parts
	}
}

// GPP cpassword scanner
var cpassRe = regexp.MustCompile(`cpassword="([^"]+)"`)
var userNameRe = regexp.MustCompile(`userName="([^"]+)"`)

func scanCpassword(file string, data []byte) []CpasswordFinding {
	var findings []CpasswordFinding
	content := string(data)
	matches := cpassRe.FindAllStringSubmatch(content, -1)
	for _, m := range matches {
		user := ""
		if um := userNameRe.FindStringSubmatch(content); len(um) > 1 {
			user = um[1]
		}
		findings = append(findings, CpasswordFinding{
			File:      file,
			User:      user,
			Cpassword: m[1],
		})
	}
	return findings
}

// Script password scanner
func scanScriptPasswords(file, content string, patterns []*regexp.Regexp) []ScriptPasswordFinding {
	var findings []ScriptPasswordFinding
	lines := strings.Split(content, "\n")
	for i, line := range lines {
		for _, p := range patterns {
			if p.MatchString(line) {
				findings = append(findings, ScriptPasswordFinding{
					File:    file,
					Line:    strings.TrimSpace(line),
					LineNum: i + 1,
				})
				break
			}
		}
	}
	return findings
}

// File helpers
func readFilePath(path string) ([]byte, error) {
	return io.ReadAll(func() io.Reader {
		// lazy open
		f, err := openFile(path)
		if err != nil {
			return strings.NewReader("")
		}
		return f
	}())
}

func openFile(path string) (io.ReadCloser, error) {
	// os.Open via standard library - avoids import cycle
	// Using a var to allow test injection
	return defaultOpen(path)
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

// parseAuditCSV reads Advanced Audit Policy rows: Machine Name,Policy Target,Subcategory,GUID,Inclusion,Exclusion,Setting Value.
func parseAuditCSV(data []byte, s *GPOSettings) {
	text := strings.ReplaceAll(string(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))), "\r", "")
	for i, line := range strings.Split(text, "\n") {
		f := strings.Split(line, ",")
		if i == 0 || len(f) < 7 {
			continue
		}
		s.AdvancedAudit[strings.TrimSpace(f[2])] = parseInt(strings.TrimSpace(f[6]))
	}
}
