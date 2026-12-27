package output

import (
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
)

func TestReachNoteCounts(t *testing.T) {
	for _, c := range []struct {
		start string
		total int
		want  string
	}{
		{"S-1-5-21-1-2-3-1118", 1, "One user, computer or group has"},
		{"S-1-5-21-1-2-3-1118", 3, "3 users, computers and groups have"},
		{"S-1-5-11", 1, "Any ordinary user account has"},
		{"S-1-5-11", 4, "In all, 4 users"},
	} {
		g := &graph.Graph{Paths: []graph.AttackPath{{StartID: c.start}}}
		g.Stats.TotalPaths = c.total
		got := reachNote(g)
		if !strings.Contains(got, c.want) || (c.total == 1 && strings.Contains(got, "In all")) {
			t.Errorf("%s x%d: %q", c.start, c.total, got)
		}
	}
}
