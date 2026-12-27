package graph

import (
	"fmt"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// shareReaderProof marks a PasswordInFile edge taken from the file's NTFS permissions alone. The
// share's own permissions, which can be narrower, were not checked.
const shareReaderProof = "NTFS permissions only"

// emitShareCredentialEdges links who can read a file on a share to the domain account whose
// password or hash it holds (--search-shares). The scan account opened the file, so its edge is
// certain; other readers come from the file's permissions.
func emitShareCredentialEdges(data *model.ScanData, bySAM map[string]string, isPriv func(string) bool, ensure func(string) string,
	addEdge func(src, tgt, kind string, isACL, inherited bool, proof string, poc shellCmd, rem string)) {
	if data.ShareSearch == nil {
		return
	}
	scanner, scannerPriv := "", true
	if data.Coverage != nil {
		scanner = bySAM[strings.ToLower(data.Coverage.ScanAccount)]
		for _, a := range data.Accounts {
			if scanner != "" && strings.EqualFold(a.SAMAccountName, data.Coverage.ScanAccount) {
				scannerPriv = a.IsPrivileged || isPriv(a.SID)
			}
		}
	}
	onDC, known := map[string]bool{}, map[string]bool{}
	for _, dc := range data.DCs {
		onDC[strings.ToLower(dc.Hostname)] = true
		known[dc.SID] = true
	}
	for _, a := range data.Accounts {
		known[a.SID] = a.IsEnabled
	}
	for _, g := range data.Groups {
		known[g.SID] = true
	}
	for _, c := range data.Computers {
		known[c.SID] = c.IsEnabled
	}
	done := map[[2]string]bool{}
	for _, f := range data.ShareSearch.Findings {
		tgt := bySAM[strings.ToLower(f.Account)]
		if f.Account == "" || tgt == "" {
			continue
		}
		where := fmt.Sprintf(`\\%s\%s\%s line %d`, f.Host, f.Share, strings.ReplaceAll(f.Path, "/", `\`), f.LineNum)
		link := func(src, proof string) {
			if src == "" || src == tgt || done[[2]string{src, tgt}] {
				return
			}
			done[[2]string{src, tgt}] = true
			addEdge(src, tgt, "PasswordInFile", false, false, proof,
				cmdf("smbclient //%s/%s -U '<domain>/<user>%%<pass>' -c 'get \"%s\"'", f.Host, f.Share, f.Path),
				"Delete the file, change the account's password, and limit who can read the share")
		}
		if !scannerPriv {
			link(scanner, "The scan account read "+f.Account+"'s credentials in "+where)
		}
		for _, sid := range f.Readers {
			if sid = domainReader(sid, onDC[strings.ToLower(f.Host)], known); sid != "" && !isPriv(sid) {
				link(ensure(sid), "Can read "+f.Account+"'s credentials in "+where+" ("+shareReaderProof+")")
			}
		}
	}
}

// domainReader returns the domain principal behind a SID in a file's permissions, or "" when it
// is none: a service account (S-1-5-80, S-1-5-19), a local account or group of the file server, a
// Samba Unix ID, or an account that was not collected. On a DC the BUILTIN groups are the domain's;
// elsewhere they are local, and only Users is followed, because Windows puts every domain user in it.
func domainReader(sid string, onDC bool, known map[string]bool) string {
	switch {
	case sid == "S-1-1-0" || sid == "S-1-5-11":
		return sid
	case strings.HasPrefix(sid, "S-1-5-32-") && !onDC:
		if sid == "S-1-5-32-545" {
			return "S-1-5-11"
		}
		return ""
	case known[sid]:
		return sid
	}
	return ""
}
