package graph

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

func TestPasswordInFileEdges(t *testing.T) {
	const d = "S-1-5-21-1-2-3"
	data := func(scanner string) *model.ScanData {
		return &model.ScanData{
			Domain:   &model.DomainInfo{FQDN: "corp.local", SID: d},
			Coverage: &model.Coverage{Source: "ldap", ScanAccount: scanner},
			Groups:   []model.Group{{SAMAccountName: "Domain Users", SID: d + "-513", DN: "CN=Domain Users,DC=corp,DC=local"}},
			Accounts: []model.Account{
				{SAMAccountName: "ann", SID: d + "-1101", DN: "CN=ann,DC=corp,DC=local", IsEnabled: true},
				{SAMAccountName: "svc", SID: d + "-1102", DN: "CN=svc,DC=corp,DC=local", IsEnabled: true},
				{SAMAccountName: "boss", SID: d + "-1103", DN: "CN=boss,DC=corp,DC=local", IsEnabled: true, IsPrivileged: true},
			},
			ShareSearch: &model.ShareSearch{Reached: 1, Findings: []model.ShareFinding{
				{Host: "fs1", Share: "it", Path: "a/b.txt", LineNum: 3, Account: "svc", Readers: []string{d + "-513", "S-1-5-32-544", "S-1-22-2-0",
					"S-1-5-80-1-2-3-4-5", "S-1-5-19", "S-1-5-32-547", "S-1-5-21-7-7-7-1001"}},
				{Host: "fs1", Share: "it", Path: "x.txt", LineNum: 1, Account: ""},
				{Host: "fs1", Share: "it", Path: "own.txt", LineNum: 1, Account: "ann"},
			}},
		}
	}
	edges := func(g *Graph) map[string]float64 {
		out := map[string]float64{}
		for _, e := range g.Edges {
			if e.Kind == "PasswordInFile" {
				out[strings.TrimPrefix(e.Source, d)+">"+strings.TrimPrefix(e.Target, d)] = EdgeLikelihood(e)
			}
		}
		return out
	}
	got := edges(Build(data("ann")))
	if len(got) != 2 || got["-1101>-1102"] != 0.85 || got["-513>-1102"] != 0.4 {
		t.Errorf("scan as ann: %v", got)
	}
	// An administrator can open everything, so only the file's permissions say who else can.
	if got := edges(Build(data("boss"))); len(got) != 1 || got["-513>-1102"] != 0.4 {
		t.Errorf("scan as an administrator: %v", got)
	}
}
