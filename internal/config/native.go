package config

import "github.com/Adarsh-S-R/KeylineAD/internal/model"

// NativeCatalog holds KeylineAD-native rules. They are original to this project,
// carry "kad-" IDs, and are excluded from the parity score.
var NativeCatalog = []CheckMeta{
	{"kad-0001", "Orphaned adminCount Accounts", "Privileged Access Management", model.SeverityModerate, 2, 2, true},
	{"kad-0002", "Kerberoastable Privileged Accounts", "Privileged Access Management", model.SeverityCritical, 10, 3, true},
	{"kad-0003", "RBCD Configured on Domain Controllers or Privileged Accounts", "Privileged Access Management", model.SeverityHigh, 5, 3, false},
	{"kad-0004", "Unprivileged Control over OUs and GPO Links", "Policy and Configuration Management", model.SeverityModerate, 4, 3, false},
	{"kad-0005", "Pre-Created Computer Accounts with Default Password", "Authentication and Authorization", model.SeverityHigh, 5, 2, true},
	{"kad-0006", "Enrollable Certificate Templates with Weak Key Size", "Policy and Configuration Management", model.SeverityModerate, 2, 2, false},
}

// AllChecks returns the parity catalog followed by the native rules.
func AllChecks() []CheckMeta {
	all := make([]CheckMeta, 0, len(CheckCatalog)+len(NativeCatalog))
	all = append(all, CheckCatalog...)
	return append(all, NativeCatalog...)
}
