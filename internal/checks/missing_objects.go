package checks

import (
	"slices"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Kinds of directory object that a rule needs before it can say Secure: u users, c computers
// (domain controllers included), g groups. A rule needs a kind when its findings are about such
// objects or their permissions, or when it cannot tell who is privileged without them. Every
// domain holds all three, so a data set with none of one kind did not read it.
var objectsNeeded = func() map[string]string {
	m := map[string]string{}
	add := func(kinds, ids string) {
		for _, id := range strings.Fields(ids) {
			m["kad-"+id] = kinds
		}
	}
	add("u", "auth-001 auth-003 auth-004 auth-006 auth-007 auth-008 auth-009 auth-010 auth-016 auth-017 auth-018 "+
		"auth-019 auth-020 auth-021 auth-026 auth-029 auth-030 auth-034 auth-035 dir-035 pam-008 pam-042")
	add("c", "auth-025 cfg-005 cfg-034 cfg-046 cfg-048 cfg-071 dir-008 dir-042 pam-006")
	add("g", "pam-002 pam-010 pam-021 pam-022 pam-028 pam-029 pam-037 pam-038 pam-049")
	add("ug", "auth-002 auth-036 pam-001 pam-003 pam-007 pam-009 pam-012 pam-013 pam-015 pam-016 pam-019 pam-020 "+
		"pam-023 pam-024 pam-032 pam-034 pam-035 pam-046 pam-048 pam-051 pam-052 pam-055 pam-056")
	add("uc", "auth-005 auth-031 dir-018 dir-033 dir-034 dir-041 adcs-esc14 pam-014 pam-036 pam-050 pam-053")
	add("cg", "pam-018")
	add("ucg", "pam-031 pam-039 pam-057 pam-058 pam-059")
	return m
}()

// missingObjects says which objects rule id needs and the data does not hold, or "". Data with no
// coverage record (hand-made JSON) is taken as it is.
func missingObjects(id string, data *model.ScanData) string {
	if !covKnown(data) {
		return ""
	}
	var missing []string
	for _, k := range []struct {
		kind, name string
		n          int
	}{{"u", "users", len(data.Accounts)}, {"c", "computers", len(data.Computers) + len(data.DCs)}, {"g", "groups", len(data.Groups)}} {
		if k.n == 0 && strings.Contains(objectsNeeded[id], k.kind) {
			missing = append(missing, k.name)
		}
	}
	if len(missing) == 0 {
		return ""
	}
	slices.Sort(missing)
	return "the data holds no " + strings.Join(missing, " and no ") + "; nothing was found in the rest"
}
