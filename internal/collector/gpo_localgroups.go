package collector

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// GPO-derived local group membership.
//
// Two GPO settings put domain principals into a computer's local groups:
//
//   - Restricted Groups, GptTmpl.inf [Group Membership] (MS-GPSB 2.2.10):
//     "<group>__Members = v1,v2" sets the group's membership to the list, and
//     "<member>__Memberof = g1,g2" makes <member> a member of each listed group.
//     Groups and values are "*<SID>" or a plain name.
//   - Group Policy Preferences Local Users and Groups, Machine\Preferences\Groups\Groups.xml
//     (MS-GPPREF 2.2.1.11.1): <Group><Properties action groupSid groupName deleteAllUsers
//     deleteAllGroups><Members><Member name sid action="ADD|REMOVE"/>. groupSid wins over
//     groupName and a member's sid wins over its name. deleteAllUsers / deleteAllGroups clear
//     the existing user / group members before the member list is processed. action C (create)
//     leaves an existing group untouched, D deletes it, R deletes and re-creates it, U updates.
//
// Only the BUILTIN groups that grant host access are kept: they become AdminTo, CanRDP,
// ExecuteDCOM and CanPSRemote edges in the graph.

// fgHostAccessGroups maps the BUILTIN group SIDs kad models to their usual names.
var fgHostAccessGroups = map[string]string{
	"S-1-5-32-544": "Administrators",
	"S-1-5-32-555": "Remote Desktop Users",
	"S-1-5-32-562": "Distributed COM Users",
	"S-1-5-32-580": "Remote Management Users",
}

// fgGroupSID returns the BUILTIN SID of a host-access group named by "*SID", a bare SID, or its
// English name (optionally "BUILTIN\" prefixed or with GPMC's " (built-in)" suffix). Other
// groups give "".
func fgGroupSID(ref string) string {
	r := strings.TrimSpace(ref)
	r = strings.TrimPrefix(r, "*")
	if strings.HasPrefix(strings.ToUpper(r), "S-1-") {
		r = strings.ToUpper(r)
		if _, ok := fgHostAccessGroups[r]; ok {
			return r
		}
		return ""
	}
	l := strings.ToLower(r)
	l = strings.TrimPrefix(l, `builtin\`)
	l = strings.TrimSpace(strings.TrimSuffix(l, "(built-in)"))
	for sid, name := range fgHostAccessGroups {
		if l == strings.ToLower(name) {
			return sid
		}
	}
	return ""
}

// fgMember turns a Restricted Groups value ("*SID" or a name) into a member.
func fgMember(v string) (model.GPOLocalMember, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return model.GPOLocalMember{}, false
	}
	if strings.HasPrefix(v, "*") {
		sid := strings.ToUpper(strings.TrimSpace(v[1:]))
		if sid == "" {
			return model.GPOLocalMember{}, false
		}
		return model.GPOLocalMember{SID: sid}, true
	}
	return model.GPOLocalMember{Name: v}, true
}

// fgRestrictedLocalGroups converts parsed [Group Membership] entries into local-group settings
// for the host-access groups, sorted for deterministic output.
func fgRestrictedLocalGroups(rg map[string][]string) []model.GPOLocalGroup {
	keys := make([]string, 0, len(rg))
	for k := range rg {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []model.GPOLocalGroup
	for _, key := range keys {
		k := strings.TrimSpace(key)
		lower := strings.ToLower(k)
		switch {
		case strings.HasSuffix(lower, "__members"):
			sid := fgGroupSID(k[:len(k)-len("__members")])
			if sid == "" {
				continue
			}
			g := model.GPOLocalGroup{GroupSID: sid, Source: "RestrictedGroups", Replace: true}
			for _, v := range rg[key] {
				if m, ok := fgMember(v); ok {
					g.Add = append(g.Add, m)
				}
			}
			out = append(out, g)
		case strings.HasSuffix(lower, "__memberof"):
			m, ok := fgMember(k[:len(k)-len("__memberof")])
			if !ok {
				continue
			}
			for _, v := range rg[key] {
				if sid := fgGroupSID(v); sid != "" {
					out = append(out, model.GPOLocalGroup{GroupSID: sid, Source: "RestrictedGroups", Add: []model.GPOLocalMember{m}})
				}
			}
		}
	}
	return out
}

type fgGPPGroups struct {
	Disabled string       `xml:"disabled,attr"`
	Groups   []fgGPPGroup `xml:"Group"`
}

type fgGPPGroup struct {
	Name     string        `xml:"name,attr"`
	Disabled string        `xml:"disabled,attr"`
	Props    fgGPPProps    `xml:"Properties"`
	Filters  *fgGPPFilters `xml:"Filters"`
}

type fgGPPFilters struct {
	Inner string `xml:",innerxml"`
}

type fgGPPProps struct {
	Action          string         `xml:"action,attr"`
	GroupSID        string         `xml:"groupSid,attr"`
	GroupName       string         `xml:"groupName,attr"`
	DeleteAllUsers  string         `xml:"deleteAllUsers,attr"`
	DeleteAllGroups string         `xml:"deleteAllGroups,attr"`
	Members         []fgGPPMemberX `xml:"Members>Member"`
}

type fgGPPMemberX struct {
	Name   string `xml:"name,attr"`
	SID    string `xml:"sid,attr"`
	Action string `xml:"action,attr"`
}

// fgParseGroupsXML parses a GPP Groups.xml and returns the settings it makes on the host-access
// BUILTIN groups, in file order (GPP processes items top to bottom).
func fgParseGroupsXML(data []byte) ([]model.GPOLocalGroup, error) {
	data = decodeUTF16(data)
	var doc fgGPPGroups
	dec := xml.NewDecoder(bytes.NewReader(data))
	// The bytes are UTF-8 by now whatever the declaration says.
	dec.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("Groups.xml: %w", err)
	}
	if doc.Disabled == "1" {
		return nil, nil
	}
	var out []model.GPOLocalGroup
	for _, item := range doc.Groups {
		if item.Disabled == "1" {
			continue
		}
		p := item.Props
		sid := ""
		if strings.TrimSpace(p.GroupSID) != "" {
			sid = fgGroupSID(p.GroupSID) // groupSid takes precedence over groupName
		} else {
			sid = fgGroupSID(p.GroupName)
			if sid == "" {
				sid = fgGroupSID(item.Name)
			}
		}
		if sid == "" {
			continue
		}
		action := strings.ToUpper(strings.TrimSpace(p.Action))
		if action == "" {
			action = "U"
		}
		if action == "C" || action == "D" {
			continue // BUILTIN groups always exist: create leaves them alone, delete is refused
		}
		g := model.GPOLocalGroup{
			GroupSID:        sid,
			Source:          "GPP",
			DeleteAllUsers:  p.DeleteAllUsers == "1",
			DeleteAllGroups: p.DeleteAllGroups == "1",
			Filtered:        item.Filters != nil && strings.TrimSpace(item.Filters.Inner) != "",
		}
		g.Replace = action == "R" || (g.DeleteAllUsers && g.DeleteAllGroups)
		for _, m := range p.Members {
			mem := model.GPOLocalMember{SID: strings.ToUpper(strings.TrimSpace(m.SID)), Name: strings.TrimSpace(m.Name)}
			if mem.SID == "" && mem.Name == "" {
				continue
			}
			switch strings.ToUpper(strings.TrimSpace(m.Action)) {
			case "ADD":
				g.Add = append(g.Add, mem)
			case "REMOVE":
				g.Remove = append(g.Remove, mem)
			}
		}
		if len(g.Add) == 0 && len(g.Remove) == 0 && !g.Replace && !g.DeleteAllUsers && !g.DeleteAllGroups {
			continue
		}
		out = append(out, g)
	}
	return out, nil
}

// fgListOrphanFolders returns the {GUID} folders under policiesDir that belong to no GPO in
// known (lower-case GUIDs without braces), sorted.
func fgListOrphanFolders(entries []string, known map[string]bool) []string {
	var out []string
	for _, name := range entries {
		if !guidDirRe.MatchString(name) {
			continue
		}
		if !known[strings.ToLower(strings.Trim(name, "{}"))] {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}
