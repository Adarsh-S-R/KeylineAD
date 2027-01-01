package checks

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

const (
	registryDenied = "the DC did not return it over remote registry, which usually needs an administrator account"
	ldapsSilent    = "no DC completed a TLS connection on port 636, so LDAPS is probably not set up"
	guestRefused   = "no DC answered over SMB: not reached, the anonymous or Guest session failed for a reason other than a refused logon, or it could not list the shares"
)

// notProbed is the NotEvaluable result for a value only the --profile full DC probes read. When
// those probes ran and the value is still missing, telling the user to run them again is wrong:
// it says why nothing came back instead.
func notProbed(data *model.ScanData, what, why, need string) model.CheckResult {
	if data.Coverage != nil && data.Coverage.DCProbes {
		return notEvaluable(what + " not read: " + why)
	}
	return notEvaluable(what + " " + need)
}

func dcName(dc model.DomainController) string {
	if dc.Hostname == "" {
		return dc.DN
	}
	return dc.Hostname
}

// dcsNotRead names the real DCs (not the Entra Kerberos object) for which read reports that the
// value was not collected: unreachable, or registry or share access refused.
func dcsNotRead(data *model.ScanData, read func(model.DomainController) bool) []string {
	var out []string
	for _, dc := range model.RealDCs(data.DCs) {
		if !read(dc) {
			out = append(out, dcName(dc))
		}
	}
	sort.Strings(out)
	return out
}

// secureOnReadDCs is the result of a per-DC rule that found nothing on the DCs it could read:
// Secure when every DC was read, otherwise NotEvaluable naming the DCs that were not, so a DC
// that could not be reached is never reported as fine.
func secureOnReadDCs(data *model.ScanData, what string, read func(model.DomainController) bool) model.CheckResult {
	if miss := dcsNotRead(data, read); len(miss) > 0 {
		return notEvaluable(fmt.Sprintf("%s not read on %s; nothing found on the other DCs", what, strings.Join(miss, ", ")))
	}
	return secure()
}

// activeComputers are the member computers a host sweep has to answer for: enabled ones that logged
// on in the 90 days before the scan, or all enabled ones when logon times were not collected. An
// account left behind by a machine that is gone holds no answer back.
func activeComputers(data *model.ScanData) []model.Computer {
	dcs := map[string]bool{}
	for _, dc := range data.DCs {
		if dc.DN != "" {
			dcs[strings.ToLower(dc.DN)] = true
		}
	}
	logons := r1HasLastLogon(data)
	return keep(data.Computers, func(c model.Computer) bool {
		return c.IsEnabled && !dcs[strings.ToLower(c.DN)] &&
			(!logons || c.LastLogon != nil && !r1Older(data, c.LastLogon, 90, r1ReplSlack))
	})
}

// secureOnSweptHosts is secureOnReadDCs that also needs an answer from every active member computer.
func secureOnSweptHosts(data *model.ScanData, what string, readDC func(model.DomainController) bool, read func(model.Computer) bool) model.CheckResult {
	miss := dcsNotRead(data, readDC)
	var members []string
	for _, c := range activeComputers(data) {
		if !read(c) {
			members = append(members, c.Name)
		}
	}
	sort.Strings(members)
	if miss = append(miss, members...); len(miss) > 0 {
		return notEvaluable(fmt.Sprintf("%s not read on %s; nothing found on the other hosts", what, r1Join(miss, 5)))
	}
	return secure()
}

func computerSweepAnswered(c model.Computer) bool {
	return c.VNCOpen != nil || c.SNMPPublicCommunity != nil || c.FTPAnonymousAccess != nil || c.TelnetOpen != nil ||
		c.SSHOutdatedOrWeak != nil || c.RedisUnauthAccess != nil || c.MongoDBUnauthAccess != nil
}

// sweepAnswered reports whether a DC answered any of the --sweep-hosts service probes. The probes
// leave a value nil when the port is closed or filtered (FTP, SSH, Redis and MongoDB always, VNC
// and Telnet when the firewall drops the packet), so a nil on a DC that answered another probe
// means the service is not reachable there. SNMP is false on every host that answered anything.
func sweepAnswered(dc model.DomainController) bool {
	return dc.VNCOpen != nil || dc.SNMPPublicCommunity != nil || dc.FTPAnonymousAccess != nil || dc.TelnetOpen != nil ||
		dc.SSHOutdatedOrWeak != nil || dc.RedisUnauthAccess != nil || dc.MongoDBUnauthAccess != nil
}
