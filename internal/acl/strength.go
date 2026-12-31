package acl

// StrongerRight reports whether right a should be named instead of right b when a principal holds
// both: by how much each gives, then by name, so the order of the ACEs does not matter.
func StrongerRight(a, b string) bool {
	rank := func(r string) int {
		switch r {
		case "":
			return 0
		case "GenericAll":
			return 6
		case "WriteDacl":
			return 5
		case "WriteOwner":
			return 4
		case "GenericWrite":
			return 3
		case "Owner":
			return 1
		}
		return 2
	}
	if ra, rb := rank(a), rank(b); ra != rb {
		return ra > rb
	}
	return a < b
}
