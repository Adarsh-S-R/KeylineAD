package collector

import (
	"fmt"
	"io/fs"
	"maps"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// replDir answers the base reads of replNeighbors with the values per partition, the way AD does:
// more values than page come back in ranges.
type replDir struct {
	ldapSearcher
	values map[string][]string
	page   int
	fail   string
}

func (d replDir) Search(r *ldap.SearchRequest) (*ldap.SearchResult, error) {
	if r.BaseDN == d.fail {
		return nil, ldap.NewError(ldap.LDAPResultInsufficientAccessRights, fmt.Errorf("denied"))
	}
	from := 0
	_, _ = fmt.Sscanf(r.Attributes[0], replNeighborsAttr+";range=%d-*", &from)
	all := d.values[r.BaseDN]
	name, part := replNeighborsAttr, all
	if d.page > 0 && len(all) > d.page {
		end := min(from+d.page, len(all))
		upper := fmt.Sprint(end - 1)
		if end == len(all) {
			upper = "*"
		}
		name, part = fmt.Sprintf("%s;range=%d-%s", replNeighborsAttr, from, upper), all[from:end]
	}
	e := ldap.NewEntry(r.BaseDN, map[string][]string{})
	if len(part) > 0 {
		e = ldap.NewEntry(r.BaseDN, map[string][]string{name: part})
	}
	return &ldap.SearchResult{Entries: []*ldap.Entry{e}}, nil
}

func replXML(nc, source string, failures int) string {
	return fmt.Sprintf("<DS_REPL_NEIGHBOR>\n\t<pszNamingContext>%s</pszNamingContext>\n\t<pszSourceDsaDN>CN=NTDS Settings,CN=%s,CN=Servers,CN=S,CN=Sites</pszSourceDsaDN>\n\t<cNumConsecutiveSyncFailures>%d</cNumConsecutiveSyncFailures>\n</DS_REPL_NEIGHBOR>\n", nc, source, failures)
}

func TestReplNeighborsReadsEveryPartitionAndRange(t *testing.T) {
	var many []string
	for i := range 7 {
		many = append(many, replXML("DC=c", fmt.Sprintf("DC%d", i), i))
	}
	values := map[string][]string{"DC=c": many, "CN=Configuration": {replXML("CN=Configuration", "DC1", 0)}}
	for _, page := range []int{0, 2} {
		c := &Client{baseDN: "DC=c", configDN: "CN=Configuration", schemaDN: "CN=Schema", conn: replDir{values: values, page: page}}
		got, ok := c.replNeighbors()
		if !ok || len(got) != 8 || got[6].Source != "DC6" || got[6].Failures != 6 {
			t.Errorf("page %d: ok=%v %d %+v", page, ok, len(got), got)
		}
	}
}

// One partition that cannot be read, or one value that cannot be parsed, leaves the DC unread:
// half an answer must not pass for a healthy one.
func TestReplNeighborsAllOrNothing(t *testing.T) {
	good := []string{replXML("DC=c", "DC1", 0)}
	for name, d := range map[string]replDir{
		"denied":     {values: map[string][]string{"DC=c": good}, fail: "CN=Schema"},
		"unparsable": {values: map[string][]string{"DC=c": good, "CN=Configuration": {"<truncated"}}},
		"other root": {values: map[string][]string{"DC=c": {"<DS_REPL_CURSOR/>"}}},
	} {
		c := &Client{baseDN: "DC=c", configDN: "CN=Configuration", schemaDN: "CN=Schema", conn: d}
		if got, ok := c.replNeighbors(); ok {
			t.Errorf("%s: read %+v", name, got)
		}
	}
}

func FuzzReplAndGPT(f *testing.F) {
	f.Add(replXML("DC=c", "DC1", 3))
	f.Add("[General]\r\nVersion=65539\r\n")
	f.Add("\xff\xfe[\x00G\x00")
	f.Fuzz(func(t *testing.T, s string) {
		parseReplNeighbor(s)
		if v, ok := parseGPTVersion([]byte(s)); ok && v < 0 {
			t.Errorf("negative version %d", v)
		}
	})
}

// One file the account may not read, or that makes no sense, leaves out that GPO only: the others
// are still compared, and an absent file is a finding of its own.
func TestGPTVersionsPerFile(t *testing.T) {
	gpos := []model.GPO{{GUID: "{A}"}, {GUID: "{B}"}, {GUID: "{C}"}, {GUID: "D", FileSysPath: `\\c\sysvol\c\Policies\{D-DIR}`}}
	got := gptVersions("c", gpos, func(p string) ([]byte, error) {
		switch p {
		case `c\Policies\{A}\GPT.INI`:
			return []byte("[General]\r\nVersion=4\r\n"), nil
		case `c\Policies\{B}\GPT.INI`:
			return nil, fs.ErrPermission
		case `c\Policies\{D-DIR}\GPT.INI`:
			return nil, fs.ErrNotExist
		}
		return []byte("junk"), nil
	})
	if want := map[string]int{"{A}": 4, "D": -1}; !maps.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// Only a wrong name or password costs a failed logon. A DC that wants channel binding refuses with
// the same LDAP code, and says nothing about the other DCs.
func TestReplicationStopsOnlyOnRefusedPassword(t *testing.T) {
	refusal := func(data string) error {
		return fmt.Errorf("NTLM bind: %w", ldap.NewError(ldap.LDAPResultInvalidCredentials,
			fmt.Errorf("80090308: LdapErr: DSID-0C09, comment: AcceptSecurityContext error, data %s", data)))
	}
	for data, want := range map[string]bool{"52e, v4563": true, "80090346, v4563": false, "80090302, v4563": false} {
		if got := (ProbeConfig{}).noteRefusedLogon(refusal(data)); got != want {
			t.Errorf("%s: stop = %v, want %v", data, got, want)
		}
	}
}
