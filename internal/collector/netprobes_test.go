package collector

import "testing"

func TestBuildSNMPv1GetRequestWellFormed(t *testing.T) {
	req := buildSNMPv1GetRequest("public", snmpSysDescrOID)
	tag, content, next, ok := readBERTLV(req, 0)
	if !ok || tag != 0x30 || next != len(req) {
		t.Fatalf("request is not one well-formed top-level SEQUENCE: ok=%v tag=%x next=%d len=%d", ok, tag, next, len(req))
	}
	vtag, vcontent, off, ok := readBERTLV(content, 0)
	if !ok || vtag != 0x02 || len(vcontent) != 1 || vcontent[0] != 0 {
		t.Fatalf("expected version INTEGER 0, got tag=%x content=%v", vtag, vcontent)
	}
	ctag, ccontent, off2, ok := readBERTLV(content, off)
	if !ok || ctag != 0x04 || string(ccontent) != "public" {
		t.Fatalf("expected community OCTET STRING \"public\", got tag=%x content=%q", ctag, ccontent)
	}
	ptag, _, _, ok := readBERTLV(content, off2)
	if !ok || ptag != 0xA0 {
		t.Fatalf("expected GetRequest-PDU tag 0xA0, got %x", ptag)
	}
}

func TestIsValidSNMPGetResponse(t *testing.T) {
	// GetResponse-PDU mirroring the request structure but tagged 0xA2, with a NULL value for sysDescr.
	varbind := berSequence(berOID(snmpSysDescrOID), berNull())
	varbindList := berSequence(varbind)
	var pduContent []byte
	pduContent = append(pduContent, berInt(1)...)
	pduContent = append(pduContent, berInt(0)...)
	pduContent = append(pduContent, berInt(0)...)
	pduContent = append(pduContent, varbindList...)
	pdu := berEncode(0xA2, pduContent)
	var msg []byte
	msg = append(msg, berInt(0)...)
	msg = append(msg, berOctetString("public")...)
	msg = append(msg, pdu...)
	resp := berEncode(0x30, msg)

	if !isValidSNMPGetResponse(resp, "public") {
		t.Fatal("expected valid GetResponse for matching community")
	}
	if isValidSNMPGetResponse(resp, "private") {
		t.Fatal("expected mismatch for a different community string")
	}
	if isValidSNMPGetResponse([]byte{0x01, 0x02}, "public") {
		t.Fatal("expected false for garbage input")
	}
}
