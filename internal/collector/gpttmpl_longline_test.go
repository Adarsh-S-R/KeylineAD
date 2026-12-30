package collector

import (
	"fmt"
	"strings"
	"testing"
)

// A [Privilege Rights] line with 1500 SIDs is about 73 KB, past bufio.Scanner's 64 KB default.
// The parse used to stop there without an error, so the password policy after it vanished
// while the GPO still counted as read.
func TestGptTmplLongLineKeepsTheRest(t *testing.T) {
	sids := make([]string, 1500)
	for i := range sids {
		sids[i] = fmt.Sprintf("*S-1-5-21-1111111111-2222222222-3333333333-%d", 10000+i)
	}
	inf := "[Unicode]\r\nUnicode=yes\r\n[Privilege Rights]\r\nSeRemoteInteractiveLogonRight = " +
		strings.Join(sids, ",") + "\r\nSeDebugPrivilege = *S-1-5-32-544\r\n" +
		"[System Access]\r\nMinimumPasswordLength = 14\r\n"
	if len(inf) <= 64*1024 {
		t.Fatalf("test line too short: %d bytes", len(inf))
	}
	s := &GPOSettings{AuditPolicy: map[string]int{}, SecurityOptions: map[string]string{}, PrivilegeRights: map[string][]string{}, RestrictedGroups: map[string][]string{}}
	if err := parseGptTmpl([]byte(inf), s); err != nil {
		t.Fatalf("parse error: %v", err)
	}
	if got := len(s.PrivilegeRights["SeRemoteInteractiveLogonRight"]); got != 1500 {
		t.Fatalf("SeRemoteInteractiveLogonRight members = %d, want 1500", got)
	}
	if got := s.PrivilegeRights["SeDebugPrivilege"]; len(got) != 1 {
		t.Fatalf("SeDebugPrivilege after the long line = %v", got)
	}
	if s.PasswordPolicy == nil || s.PasswordPolicy.MinLength != 14 {
		t.Fatalf("password policy after the long line = %+v, want MinLength 14", s.PasswordPolicy)
	}
}
