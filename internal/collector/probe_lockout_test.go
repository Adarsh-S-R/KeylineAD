package collector

import (
	"bytes"
	"testing"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// A refused logon counts against the account. The signing probe must not follow a refused NTLM
// bind with a simple bind under the same name.
func TestLDAPSigningProbeStopsOnBadCredentials(t *testing.T) {
	cfg := model.ScanConfig{Domain: "corp.local", Username: "auditor", Password: "S3cret-Pass!", InsecureLDAP: true}
	f := startFakeLDAP(t, 49, "80090308: LdapErr: DSID-0C090434, comment: AcceptSecurityContext error, data 52e, v4563", false)
	if r := probeLDAPSigningAddr(f.addr, cfg, ProbeConfig{Timeout: 2 * time.Second}); r != nil {
		t.Errorf("got %s, want nil", fmtBoolPtr(r))
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ntlmBinds != 1 || bytes.Contains(f.received.Bytes(), []byte(cfg.Password)) {
		t.Errorf("NTLM binds %d, simple bind sent %v: want one bind in all", f.ntlmBinds, bytes.Contains(f.received.Bytes(), []byte(cfg.Password)))
	}
}

// Once one DC has refused the name, the other DCs are not asked again.
func TestLDAPSigningProbeRemembersARefusedLogon(t *testing.T) {
	cfg := model.ScanConfig{Domain: "corp.local", Username: "auditor", Password: "S3cret-Pass!", InsecureLDAP: true}
	pcfg := ProbeConfig{Timeout: 2 * time.Second, logonRefused: new(bool)}
	diag := "80090308: LdapErr: DSID-0C090434, data 52e, v4563"
	first, second := startFakeLDAP(t, 49, diag, false), startFakeLDAP(t, 49, diag, false)
	probeLDAPSigningAddr(first.addr, cfg, pcfg)
	probeLDAPSigningAddr(second.addr, cfg, pcfg)
	second.mu.Lock()
	defer second.mu.Unlock()
	if second.received.Len() != 0 {
		t.Errorf("the second DC got a bind")
	}
}
