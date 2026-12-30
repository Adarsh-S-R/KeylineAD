package model

import "testing"

// splitKeyValue took the separator's index from the trimmed, lower-cased token and sliced the
// original with it. Lower-casing turns each invalid UTF-8 byte into a 3-byte U+FFFD, so a
// Windows-1252 logon script comment such as "rem K\xfcrzel=a" sliced past the end and the panic
// ended the SYSVOL walk. Found by FuzzSysvolTextScanners.
func TestCredentialKeyValueWithNonUTF8(t *testing.T) {
	for _, s := range []string{"K\xfcrzel=a", "\xff=a", "\xff\xff\xff:x", "Ⱥ=b"} {
		_, _ = DescriptionCredentialReason(s)
		_, _, _ = ScriptLineCredential("rem " + s)
		_, _, _ = ScriptLineCredential("rem password " + s)
	}
}

// A quote or bracket before the key shifted the value by one byte: "(pwd=none)" was read as
// pwd with the value "=none" and flagged, though "none" is a benign word.
func TestCredentialKeyValueAfterTrimmedPrefix(t *testing.T) {
	if r, ok := DescriptionCredentialReason("(pwd=never)"); ok {
		t.Errorf("(pwd=never) flagged: %s", r)
	}
	if _, ok := DescriptionCredentialReason("(pwd=Heartsbane7)"); !ok {
		t.Error("(pwd=Heartsbane7) not flagged")
	}
}
