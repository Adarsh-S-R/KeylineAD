package term

import (
	"bytes"
	"strings"
	"testing"
	"unicode/utf8"
)

func capture(t *testing.T, terminal, color bool, f func()) string {
	t.Helper()
	var b bytes.Buffer
	out, isTerm, col := Out, IsTerminal, Color
	Out, IsTerminal, Color = &b, terminal, color
	defer func() { Out, IsTerminal, Color = out, isTerm, col }()
	f()
	return b.String()
}

func TestLogsStayPlain(t *testing.T) {
	got := capture(t, false, false, func() {
		Banner("v1")
		Printf("[+] Saved %s\n", "a.db")
	})
	if got != "[+] Saved a.db\n" {
		t.Errorf("got %q", got)
	}
}

func TestMarkerIsColored(t *testing.T) {
	got := capture(t, true, true, func() { Println("[!] careful") })
	if got != "\x1b[33m[!]\x1b[0m careful\n" {
		t.Errorf("got %q", got)
	}
}

// A name from the directory must not be able to send escape sequences to the terminal.
func TestNamesCannotControlTheTerminal(t *testing.T) {
	got := capture(t, true, false, func() { Printf("[!] %s\n", "x\x1b[2J\x1b]0;t\x07\r\u009b1m\u202egpj\u2066") })
	if strings.ContainsAny(got, "\x1b\x07\r\u009b\u202e\u2066") {
		t.Errorf("got %q", got)
	}
}

func TestBanner(t *testing.T) {
	var got string
	capture(t, true, false, func() { got = banner("v9.9.9", 0) })
	if !strings.Contains(got, "v9.9.9") || strings.Contains(got, "\x1b") {
		t.Errorf("got %q", got)
	}
	for _, l := range strings.Split(got, "\n") {
		if utf8.RuneCountInString(l) > logoWidth {
			t.Errorf("line wider than logoWidth: %q", l)
		}
	}
	for i := range logo {
		if utf8.RuneCountInString(logo[i][0]) != utf8.RuneCountInString(logo[0][0]) || utf8.RuneCountInString(logo[i][1]) != utf8.RuneCountInString(logo[0][1]) {
			t.Errorf("logo row %d is not aligned", i)
		}
	}
}

func TestBannerFitsNarrowWindow(t *testing.T) {
	capture(t, true, false, func() {
		if got := banner("v1", 60); got != "\n  KEYLINEAD\n  Active Directory security audit  v1\n\n" {
			t.Errorf("got %q", got)
		}
		if got := banner("v1", logoWidth); !strings.Contains(got, "█") {
			t.Errorf("no logo at %d columns: %q", logoWidth, got)
		}
	})
}

func TestLogIsPlainWhileTheTerminalIsColored(t *testing.T) {
	var log bytes.Buffer
	LogTo(&log)
	defer LogTo(nil)
	screen := capture(t, true, true, func() {
		Banner("v1")
		Println("[*] working")
		Print(Paint(Red, "bad") + "\n")
	})
	if log.String() != "[*] working\nbad\n" {
		t.Errorf("log: %q", log.String())
	}
	if !strings.Contains(screen, "\x1b[31mbad") {
		t.Errorf("screen: %q", screen)
	}
}

func TestWrap(t *testing.T) {
	got := Wrap("one two  three four", 9)
	if strings.Join(got, "|") != "one two|three|four" {
		t.Errorf("got %q", got)
	}
	if Wrap("", 9) != nil {
		t.Error("empty text gave lines")
	}
}

// Error lines printed by cobra can hold text from a server too.
func TestErrorWriterCleansTheMessage(t *testing.T) {
	got := capture(t, true, true, func() {
		_, _ = ErrorWriter{}.Write([]byte(ErrorPrefix() + " data 52e, v4563\x00\x1b[2J\x1b[32mok\r\n"))
	})
	if got != "\x1b[1;31mError:\x1b[0m data 52e, v4563?[2J?[32mok\n" {
		t.Errorf("got %q", got)
	}
}
