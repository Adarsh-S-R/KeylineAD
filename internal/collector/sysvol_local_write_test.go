package collector

import (
	"strings"
	"testing"
)

// A file that cannot be written here (name too long, full disk) says nothing about the
// connection: the other files must still be fetched.
func TestLocalWriteErrorIsNotAConnectionLoss(t *testing.T) {
	fs := faultyShare()
	fs.files["corp.local/scripts/"+strings.Repeat("a", 300)+".bat"] = netUse
	_, res, err := readShare(t, fs)
	if err != nil {
		t.Fatal(err)
	}
	if res.Gaps.Lost || res.Gaps.Unread != 1 {
		t.Errorf("gaps %+v, want one unread file and the connection kept", res.Gaps)
	}
}
