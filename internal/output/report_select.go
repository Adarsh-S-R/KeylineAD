package output

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"image"
	"image/jpeg"
	"image/png"
	"math"
	"net/http"
	"os"
	"sort"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/simulate"
)

// Branding is who a report is from and for. Empty fields are left out of the report.
type Branding struct {
	Company string
	Client  string
	Logo    template.URL
}

const maxLogoBytes = 2 << 20

var brand Branding

// SetBranding sets the company, client and logo (a PNG or JPEG file) shown on every report this
// process writes. Call it before writing reports.
func SetBranding(company, client, logoPath string) error {
	b := Branding{Company: strings.TrimSpace(company), Client: strings.TrimSpace(client)}
	if logoPath != "" {
		raw, err := os.ReadFile(logoPath)
		if err != nil {
			return fmt.Errorf("--logo: %w", err)
		}
		if len(raw) > maxLogoBytes {
			return fmt.Errorf("--logo: %s is larger than 2 MB", logoPath)
		}
		ct := http.DetectContentType(raw)
		if ct != "image/png" && ct != "image/jpeg" {
			return fmt.Errorf("--logo: %s is not a PNG or JPEG image", logoPath)
		}
		if err := wholeImage(raw); err != nil {
			return fmt.Errorf("--logo: %s cannot be shown: %w", logoPath, err)
		}
		var buf bytes.Buffer
		buf.WriteString("data:" + ct + ";base64,")
		buf.WriteString(base64.StdEncoding.EncodeToString(raw))
		b.Logo = template.URL(buf.String()) //nolint:gosec // a checked image type and base64 only
	}
	brand = b
	return nil
}

// maxLogoPixels bounds the memory for reading a logo; a small file can hold a huge picture.
const maxLogoPixels = 40_000_000

// wholeImage reports why an image cannot be read to its end, such as a file that is cut off, which
// a browser shows in part or not at all. A kind of PNG or JPEG that only this library cannot read
// is fine.
func wholeImage(raw []byte) error {
	cfg, _, err := image.DecodeConfig(bytes.NewReader(raw))
	if err == nil && int64(cfg.Width)*int64(cfg.Height) > maxLogoPixels {
		return fmt.Errorf("%d x %d pixels is too large", cfg.Width, cfg.Height)
	}
	if err == nil {
		_, _, err = image.Decode(bytes.NewReader(raw))
	}
	var p png.UnsupportedError
	var j jpeg.UnsupportedError
	if errors.As(err, &p) || errors.As(err, &j) {
		return nil
	}
	return err
}

func roundPct(n, of int) int {
	if of <= 0 {
		return 0
	}
	return int(math.Round(float64(n) * 100 / float64(of)))
}

// pickWorst returns the three findings to lead with: the most severe first and, among equals,
// those that the most Tier-0 routes run through, then the heaviest rule.
func pickWorst(vuln []reportFindingItem, g *graph.Graph) []reportFindingItem {
	list := append([]reportFindingItem(nil), vuln...)
	routes := map[string]int{}
	for _, f := range list {
		if f.Severity != model.SeverityCritical && f.Severity != model.SeverityHigh {
			continue
		}
		edges := map[string]bool{}
		for _, id := range simulate.EdgesForFinding(f.CheckResult, g) {
			edges[id] = true
		}
		for _, p := range g.Paths {
			for _, id := range p.EdgeIDs {
				if edges[id] {
					routes[f.TestID]++
					break
				}
			}
		}
	}
	rank := map[model.Severity]int{model.SeverityCritical: 0, model.SeverityHigh: 1, model.SeverityModerate: 2, model.SeverityLow: 3}
	sort.SliceStable(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if rank[a.Severity] != rank[b.Severity] {
			return rank[a.Severity] < rank[b.Severity]
		}
		return routes[a.TestID] > routes[b.TestID]
	})
	if len(list) > 3 {
		list = list[:3]
	}
	return list
}

// reportSeverityGroup is one severity's findings, in report order.
type reportSeverityGroup struct {
	Severity model.Severity
	Findings []reportFindingItem
}

// groupBySeverity splits the sorted findings where the severity changes.
func groupBySeverity(vuln []reportFindingItem) []reportSeverityGroup {
	var out []reportSeverityGroup
	for _, f := range vuln {
		if len(out) == 0 || out[len(out)-1].Severity != f.Severity {
			out = append(out, reportSeverityGroup{Severity: f.Severity})
		}
		g := &out[len(out)-1]
		g.Findings = append(g.Findings, f)
	}
	return out
}

// allChecks lists every rule for the HTML report: findings (already sorted), checks that
// are fine, checks that could not be made.
func allChecks(vuln []reportFindingItem, sec, ne []model.CheckResult) []reportFindingItem {
	out := append([]reportFindingItem(nil), vuln...)
	for _, list := range [][]model.CheckResult{sec, ne} {
		for _, c := range list {
			out = append(out, enrichFinding(c))
		}
	}
	return out
}

// outcomeLabel names a check's result. Only a failed check is a finding; rules are named after the
// problem they look for, so a check that found nothing is "OK", not "passed <problem>".
func outcomeLabel(o model.Outcome) string {
	switch o {
	case model.OutcomeVulnerable:
		return "Finding"
	case model.OutcomeSecure:
		return "OK"
	}
	return "Not checked"
}

// reportRoute is one line of the "routes to domain control" table.
type reportRoute struct {
	Start, How, End string
	Steps           []string
	Likelihood      int
}

// edgePlain names edge kinds in words a reader without AD background can follow. Kinds not listed
// are shown as they are.
var edgePlain = map[string]string{
	"GenericAll": "full control", "GenericWrite": "can change it", "WriteDacl": "can change its permissions",
	"WriteOwner": "can take ownership", "Owns": "owner", "AddMember": "can add members", "AddSelf": "can add itself",
	"ForceChangePassword": "can reset the password", "AllExtendedRights": "all extended rights",
	"ReadLAPSPassword": "can read the local admin password", "ReadGMSAPassword": "can read the service password",
	"AddKeyCredentialLink": "shadow credentials", "DCSync": "can copy all password hashes",
	"AdminTo": "local administrator", "HasSession": "logged-on session", "CanRDP": "remote desktop", "PasswordInFile": "password in a file", "CanPSRemote": "PowerShell remoting",
	"AllowedToDelegate": "constrained delegation", "AllowedToAct": "resource-based delegation", "CoerceToTGT": "unconstrained delegation",
	"WriteGPLink": "can link a policy", "GPLink": "linked policy", "HasSIDHistory": "SID history",
	"SameForestTrust": "forest trust", "SpoofSIDHistory": "trust without SID filtering", "BadSuccessor": "dMSA takeover (BadSuccessor)",
	"GoldenCert": "CA key theft", "ManageCA": "manages the CA",
}

func plainEdge(kind string) string {
	switch {
	case strings.HasPrefix(kind, "CoerceAndRelay"):
		return "NTLM relay"
	case strings.HasPrefix(kind, "ESC"):
		return "certificate abuse (" + kind + ")"
	}
	if p := edgePlain[kind]; p != "" {
		return p
	}
	return kind
}

// keyRoutes picks up to six different routes, most likely first. A start that only inherits a
// route from a group it belongs to is skipped when that leaves something to show.
func keyRoutes(g *graph.Graph) []reportRoute {
	paths := resolveAttackPaths(g)
	pick := func(inherited bool) []reportRoute {
		var out []reportRoute
		for _, p := range paths {
			if len(p.Hops) == 0 || (!inherited && p.Hops[0].EdgeKind == "MemberOf") {
				continue
			}
			var how []string
			for _, h := range p.Hops {
				// Membership, containment and enrolment only connect the steps that matter.
				if h.EdgeKind != "MemberOf" && h.EdgeKind != "Contains" && h.EdgeKind != "Enroll" {
					how = append(how, plainEdge(h.EdgeKind))
				}
			}
			if len(how) == 0 {
				how = []string{"group membership"}
			}
			text := strings.Join(how, ", then ")
			out = append(out, reportRoute{Start: plainName(p.StartName), How: strings.ToUpper(text[:1]) + text[1:], End: plainName(p.EndName), Steps: how, Likelihood: p.LikelihoodPct})
			if len(out) == 6 {
				break
			}
		}
		return out
	}
	if out := pick(false); len(out) > 0 {
		return out
	}
	return pick(true)
}

// reachNote says in one sentence who can reach full control of the domain.
func reachNote(g *graph.Graph) string {
	total := g.Stats.TotalPaths
	if total == 0 {
		total = len(g.Paths)
	}
	if total == 0 {
		return "We found no route from an ordinary account to full domain control in the data collected."
	}
	for _, p := range g.Paths {
		id := strings.ToUpper(p.StartID)
		if strings.HasSuffix(id, "S-1-1-0") || strings.HasSuffix(id, "S-1-5-11") || (strings.Contains(id, "S-1-5-21-") && strings.HasSuffix(id, "-513")) {
			if total == 1 {
				return "Any ordinary user account has a possible route to full domain control."
			}
			return fmt.Sprintf("Any ordinary user account has a possible route to full domain control. In all, %d users, computers and groups do.", total)
		}
	}
	if total == 1 {
		return "One user, computer or group has a possible route to full domain control."
	}
	return fmt.Sprintf("%d users, computers and groups have a possible route to full domain control.", total)
}

// objectNames joins up to n affected objects and counts the rest.
func objectNames(objs []model.AffectedObject, total, n int) string {
	var names []string
	for _, o := range objs {
		if len(names) == n {
			break
		}
		name := o.DisplayName
		if name == "" {
			name = o.DN
		}
		if name == "" {
			name = o.ID
		}
		// "svc_sql -> CN=Domain Admins,CN=Users,DC=..." reads better as "svc_sql on Domain Admins".
		if from, to, ok := strings.Cut(name, " -> "); ok {
			name = from + " on " + rdnValue(to)
		}
		names = append(names, name)
	}
	total = max(total, len(objs))
	if len(names) == 0 {
		return fmt.Sprintf("%d object(s)", total)
	}
	s := strings.Join(names, ", ")
	if rest := total - len(names); rest > 0 {
		s += fmt.Sprintf(" and %d more", rest)
	}
	return s
}

// plainName drops the domain and the built-in authority from a graph name.
func plainName(s string) string {
	s, _, _ = strings.Cut(s, "@")
	return strings.TrimPrefix(s, "NT AUTHORITY\\")
}

// rdnValue returns the first name of a distinguished name, or s when it is not one.
func rdnValue(s string) string {
	first, _, isDN := strings.Cut(s, ",")
	if _, v, ok := strings.Cut(first, "="); ok && isDN {
		return v
	}
	return s
}

// firstSentence cuts text after its first sentence.
func firstSentence(s string) string {
	s = strings.TrimSpace(s)
	for i := 0; i+1 < len(s); i++ {
		if s[i] == '.' && s[i+1] == ' ' && !strings.HasSuffix(s[:i], "e.g") && !strings.HasSuffix(s[:i], "i.e") {
			return s[:i+1]
		}
	}
	return s
}
