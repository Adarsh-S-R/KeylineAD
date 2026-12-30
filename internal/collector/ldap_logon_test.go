package collector

import (
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// ldapPeer is the server end of an in-memory LDAP connection. handle gets each request and sends
// its own answers; a request it does not answer stays open.
func ldapPeer(t *testing.T, handle func(id int64, op *ber.Packet, send func(*ber.Packet))) *ldap.Conn {
	t.Helper()
	client, server := net.Pipe()
	go func() {
		for {
			p, err := ber.ReadPacket(server)
			if err != nil {
				return
			}
			handle(p.Children[0].Value.(int64), p.Children[1], func(r *ber.Packet) { _, _ = server.Write(r.Bytes()) })
		}
	}()
	conn := ldap.NewConn(client, false)
	conn.Start()
	t.Cleanup(func() { conn.Close(); server.Close() })
	return conn
}

func ldapMessage(id int64, op *ber.Packet) *ber.Packet {
	m := ber.NewSequence("")
	m.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, ""))
	m.AppendChild(op)
	return m
}

func ldapString(s string) *ber.Packet {
	return ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, s, "")
}

func ldapResult(id int64, tag ber.Tag, code int64, msg string) *ber.Packet {
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, ""))
	op.AppendChild(ldapString(""))
	op.AppendChild(ldapString(msg))
	return ldapMessage(id, op)
}

func ldapEntry(id int64, dn, attr, value string) *ber.Packet {
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "")
	op.AppendChild(ldapString(dn))
	attrs, a := ber.NewSequence(""), ber.NewSequence("")
	vals := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
	vals.AppendChild(ldapString(value))
	a.AppendChild(ldapString(attr))
	a.AppendChild(vals)
	attrs.AppendChild(a)
	op.AppendChild(attrs)
	return ldapMessage(id, op)
}

// logonDC is a DC of one domain that keeps the failed logons of its accounts.
type logonDC struct {
	dns, netbios string
	password     map[string]string // user -> password
	refusal      map[string]string // user -> data code whatever the password
	unknown      string            // data code for a name it does not know
	hideRootDSE  bool

	binds  []string
	failed map[string]int
}

func (d *logonDC) logon(name, pw string) string {
	d.binds = append(d.binds, name)
	user, at, isUPN := strings.Cut(name, "@")
	if !isUPN {
		at, user, _ = strings.Cut(name, `\`)
	}
	want, known := d.password[strings.ToLower(user)]
	if !known || !strings.EqualFold(at, d.dns) && !strings.EqualFold(at, d.netbios) || isUPN != strings.EqualFold(at, d.dns) {
		return d.unknown
	}
	if pw != want {
		d.failed[user]++
		return "52e"
	}
	return d.refusal[user]
}

func (d *logonDC) dial(t *testing.T) *ldap.Conn {
	d.failed = map[string]int{}
	return ldapPeer(t, func(id int64, op *ber.Packet, send func(*ber.Packet)) {
		switch op.Tag {
		case ldap.ApplicationSearchRequest:
			if !d.hideRootDSE {
				send(ldapEntry(id, "", "defaultNamingContext", "DC="+strings.ReplaceAll(d.dns, ".", ",DC=")))
			}
			send(ldapResult(id, ldap.ApplicationSearchResultDone, 0, ""))
		case ldap.ApplicationBindRequest:
			if code := d.logon(op.Children[1].Data.String(), op.Children[2].Data.String()); code != "" {
				send(ldapResult(id, ldap.ApplicationBindResponse, 49, "80090308: LdapErr: DSID-0C0903A9, comment: AcceptSecurityContext error, data "+code+", v1db1"))
				return
			}
			send(ldapResult(id, ldap.ApplicationBindResponse, 0, ""))
		}
	})
}

// A wrong password was tried under two name forms, so two mistyped scans locked an account at a
// threshold of four. Every logon with a right password that worked still does.
func TestPasswordLogonNeverFailsTwice(t *testing.T) {
	const right, wrong = "Right1!", "Wrong1!"
	for _, c := range []struct {
		name, user, domain, pw string
		dc                     logonDC
		ok                     bool
		failed                 int
		says, notSays          string
	}{
		{name: "bare name", user: "bob", domain: "corp.local", pw: right, ok: true},
		{name: "bare name, wrong password", user: "bob", domain: "corp.local", pw: wrong, failed: 1, says: "user name or the password is wrong", notSays: "user@domain"},
		{name: "DOMAIN\\user, wrong password", user: `CORP\bob`, domain: "corp.local", pw: wrong, failed: 1, says: "user@domain.fqdn", notSays: "NetBIOS"},
		{name: "user@domain, wrong password", user: "bob@corp.local", domain: "corp.local", pw: wrong, failed: 1, says: "NetBIOS", notSays: "user@domain.fqdn"},
		{name: "NetBIOS name unlike the DNS name", user: "bob", domain: "spookysec.local", pw: right, ok: true,
			dc: logonDC{dns: "spookysec.local", netbios: "THM-AD"}},
		{name: "NetBIOS name unlike the DNS name, wrong password", user: "bob", domain: "spookysec.local", pw: wrong, failed: 1,
			dc: logonDC{dns: "spookysec.local", netbios: "THM-AD"}},
		{name: "short --domain", user: "bob", domain: "corp", pw: right, ok: true},
		{name: "--domain with another suffix", user: "bob", domain: "corp.lan", pw: right, ok: true},
		{name: "--domain with another suffix, wrong password", user: "bob", domain: "corp.lan", pw: wrong, failed: 1},
		{name: "rootDSE not readable", user: "bob", domain: "corp.local", pw: right, ok: true, dc: logonDC{hideRootDSE: true}},
		{name: "rootDSE not readable, wrong password", user: "bob", domain: "corp.local", pw: wrong, failed: 1, dc: logonDC{hideRootDSE: true}},
		{name: "--domain is the NetBIOS name, rootDSE not readable", user: "bob", domain: "CORP", pw: right, ok: true, dc: logonDC{hideRootDSE: true}},
		{name: "name form the DC does not know", user: "bob", domain: "corp.lan", pw: right, ok: true, dc: logonDC{hideRootDSE: true, unknown: "525"}},
		{name: "unknown user", user: "nobody", domain: "corp.local", pw: right, dc: logonDC{unknown: "525"}, says: `"nobody@corp.local" and "CORP\\nobody"`, notSays: "try --username"},
		{name: "disabled account", user: "bob", domain: "corp.local", pw: right, dc: logonDC{refusal: map[string]string{"bob": "533"}}, says: "the account is disabled", notSays: "try --username"},
		{name: "locked account", user: "bob", domain: "corp.local", pw: right, dc: logonDC{refusal: map[string]string{"bob": "775"}}, says: "locked out", notSays: "try --username"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dc := c.dc
			if dc.dns == "" {
				dc.dns, dc.netbios = "corp.local", "CORP"
			}
			if dc.unknown == "" {
				dc.unknown = "52e" // recent Windows does not tell an unknown name from a wrong password
			}
			dc.password = map[string]string{"bob": right}
			err := bind(dc.dial(t), &model.ScanConfig{Username: c.user, Domain: c.domain, Password: c.pw}, "dc01")
			if (err == nil) != c.ok || dc.failed["bob"] != c.failed {
				t.Fatalf("err = %v, failed logons %d (want %d), names %q", err, dc.failed["bob"], c.failed, dc.binds)
			}
			if err != nil && (!strings.Contains(err.Error(), c.says) || c.notSays != "" && strings.Contains(err.Error(), c.notSays)) {
				t.Errorf("message: %v", err)
			}
			if dc.refusal != nil && len(dc.binds) != 1 {
				t.Errorf("a refused account was tried %d times: %q", len(dc.binds), dc.binds)
			}
		})
	}
}

func TestBindNames(t *testing.T) {
	for _, c := range []struct {
		user, domain, served string
		want                 []string
	}{
		{"bob", "corp.local", "corp.local", []string{"bob@corp.local", `CORP\bob`}},
		{"bob", "corp.local.", "", []string{"bob@corp.local", `CORP\bob`}},
		{"bob", "", "corp.local", []string{"bob@corp.local", "bob"}},
		{"bob", "child.corp.local", "corp.local", []string{"bob@child.corp.local", `CHILD\bob`}},
		{"bob", "OTHER", "corp.local", []string{`OTHER\bob`, ""}},
		{`THM-AD\bob`, "spookysec.local", "spookysec.local", []string{`THM-AD\bob`, ""}},
		{"bob@mail.example", "corp.local", "corp.local", []string{"bob@mail.example", ""}},
	} {
		first, other := bindNames(&model.ScanConfig{Username: c.user, Domain: c.domain}, c.served)
		if !slices.Equal([]string{first, other}, c.want) {
			t.Errorf("%s in %q on %q: %q, want %q", c.user, c.domain, c.served, []string{first, other}, c.want)
		}
	}
}
