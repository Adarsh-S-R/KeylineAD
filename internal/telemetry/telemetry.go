// Package telemetry turns exported domain controller event logs (.evtx) into the
// model.EventTelemetry summary used by the NTLM, LDAP binding and Kerberos RC4 rules.
package telemetry

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/evtx"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

const maxGroups = 500

// maxEvtxFiles bounds a directory walk, so pointing --evtx at the wrong folder cannot run away.
const maxEvtxFiles = 100000

// Load reads .evtx files. A directory is searched recursively for *.evtx (any case), the way
// log archives are usually laid out (one folder per host or per day); symbolic links to
// directories are not followed.
func Load(paths []string) (*model.EventTelemetry, error) {
	var files []string
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !fi.IsDir() {
			files = append(files, p)
			continue
		}
		var found []string
		err = filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil // an unreadable subfolder is skipped, not fatal
			}
			if !d.IsDir() && d.Type().IsRegular() && strings.EqualFold(filepath.Ext(path), ".evtx") {
				if len(files)+len(found) >= maxEvtxFiles {
					return fmt.Errorf("more than %d .evtx files under %s; point --evtx at a smaller folder", maxEvtxFiles, p)
				}
				found = append(found, path)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		sort.Strings(found)
		files = append(files, found...)
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no .evtx files found in %s", strings.Join(paths, ", "))
	}
	a := NewAggregator()
	for _, f := range files {
		if _, err := evtx.ReadFile(f, a.Add); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		a.t.Files++
	}
	return a.Result(), nil
}

// Aggregator groups events as they are read.
type Aggregator struct {
	t      *model.EventTelemetry
	groups map[string]*model.AuthUse
}

// NewAggregator starts an empty summary.
func NewAggregator() *Aggregator {
	return &Aggregator{t: &model.EventTelemetry{Channels: map[string]int{}}, groups: map[string]*model.AuthUse{}}
}

func channelName(ev evtx.Event) string {
	switch {
	case ev.Channel != "":
		return ev.Channel
	case strings.EqualFold(ev.Provider, "Microsoft-Windows-Security-Auditing"):
		return "Security"
	}
	return ev.Provider
}

// Add folds one event into the summary.
func (a *Aggregator) Add(ev evtx.Event) {
	t := a.t
	t.Events++
	t.Channels[channelName(ev)]++
	if !ev.Time.IsZero() {
		tm := ev.Time
		if t.From == nil || tm.Before(*t.From) {
			t.From = &tm
		}
		if t.To == nil || tm.After(*t.To) {
			t.To = &tm
		}
	}
	d := ev.Data
	prov := strings.ToLower(ev.Provider)
	ds := strings.Contains(prov, "activedirectory_domainservice") || strings.EqualFold(ev.Channel, "Directory Service")
	if strings.Contains(prov, "key-distribution-center") {
		t.KDCEvents++
	}
	switch {
	case ev.EventID == 4624 && strings.Contains(prov, "security-auditing"):
		t.LogonEvents++
		if strings.EqualFold(d["AuthenticationPackageName"], "NTLM") {
			t.NTLMLogons++
		}
		lm := strings.ToUpper(strings.TrimSpace(d["LmPackageName"]))
		// Anonymous (null session) logons always report NTLM V1 and carry no credential.
		anon := d["TargetUserSid"] == "S-1-5-7" || strings.EqualFold(d["TargetUserName"], "ANONYMOUS LOGON")
		if (lm == "NTLM V1" || lm == "LM") && !anon {
			src := firstNonEmpty(d["WorkstationName"], d["IpAddress"])
			a.group("legacy", ev, userOf(d["TargetDomainName"], d["TargetUserName"]), src, lm)
		}
	case ev.EventID == 8004 && strings.Contains(prov, "ntlm"):
		a.group("ntlm", ev, userOf(d["DomainName"], d["UserName"]), d["WorkstationName"], firstNonEmpty(d["SChannelName"], "NTLM"))
	case ev.EventID == 2889 && ds:
		bind := "unsigned SASL bind"
		if strings.TrimSpace(d["Data2"]) == "1" {
			bind = "simple bind without TLS"
		}
		a.group("ldap", ev, d["Data1"], hostOnly(d["Data0"]), bind)
	case ev.EventID == 3039 && ds:
		a.group("ldap", ev, d["Data1"], hostOnly(d["Data0"]), "LDAPS bind without channel binding")
	case ev.EventID == 2887 && ds:
		t.UnsignedLDAPSimple += atoi(d["Data0"])
		t.UnsignedLDAPSASL += atoi(d["Data1"])
	case ev.EventID >= 201 && ev.EventID <= 209 && strings.Contains(prov, "key-distribution-center"):
		user := firstNonEmpty(d["AccountName"], d["TargetUserName"], d["ClientName"], firstValue(ev, 0))
		svc := firstNonEmpty(d["ServiceName"], d["TargetName"], firstValue(ev, 1))
		a.group("rc4", ev, user, svc, fmt.Sprintf("KDCSVC event %d", ev.EventID))
	}
}

func (a *Aggregator) group(list string, ev evtx.Event, user, source, detail string) {
	key := fmt.Sprintf("%s|%d|%s|%s|%s", list, ev.EventID, strings.ToLower(user), strings.ToLower(source), detail)
	g, ok := a.groups[key]
	if !ok {
		if len(a.groups) >= maxGroups*5 {
			return
		}
		g = &model.AuthUse{EventID: ev.EventID, User: user, Source: source, Detail: detail, Computer: ev.Computer}
		a.groups[key] = g
	}
	g.Count++
	if !ev.Time.IsZero() && (g.LastSeen == nil || ev.Time.After(*g.LastSeen)) {
		tm := ev.Time
		g.LastSeen = &tm
	}
}

// Result returns the summary with each list sorted by count.
func (a *Aggregator) Result() *model.EventTelemetry {
	lists := map[string][]model.AuthUse{}
	for k, g := range a.groups {
		lists[strings.SplitN(k, "|", 2)[0]] = append(lists[strings.SplitN(k, "|", 2)[0]], *g)
	}
	sorted := func(l []model.AuthUse) []model.AuthUse {
		sort.Slice(l, func(i, j int) bool {
			if l[i].Count != l[j].Count {
				return l[i].Count > l[j].Count
			}
			return l[i].User+l[i].Source < l[j].User+l[j].Source
		})
		if len(l) > maxGroups {
			l = l[:maxGroups]
		}
		return l
	}
	a.t.LegacyAuth = sorted(lists["legacy"])
	a.t.NTLMAudit = sorted(lists["ntlm"])
	a.t.InsecureLDAPBinds = sorted(lists["ldap"])
	a.t.KerberosRC4 = sorted(lists["rc4"])
	return a.t
}

func userOf(domain, user string) string {
	user = strings.TrimSpace(user)
	if domain = strings.TrimSpace(domain); domain != "" && domain != "-" && user != "" {
		return domain + `\` + user
	}
	return user
}

func hostOnly(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndex(s, ":"); i > 0 && !strings.Contains(s[:i], ":") {
		return s[:i]
	}
	return s
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s = strings.TrimSpace(s); s != "" && s != "-" {
			return s
		}
	}
	return ""
}

func firstValue(ev evtx.Event, i int) string {
	if i < len(ev.DataOrder) {
		return ev.Data[ev.DataOrder[i]]
	}
	return ""
}

func atoi(s string) int {
	n := 0
	for _, r := range strings.TrimSpace(s) {
		if r < '0' || r > '9' {
			break
		}
		n = n*10 + int(r-'0')
	}
	return n
}
