// Package term prints kad's progress messages. Everything goes to standard error, so data on
// standard output stays clean. Color is used only when standard error is a terminal: a log or a
// pipe gets the same words without it, and so does the file given to LogTo.
package term

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mattn/go-isatty"
)

// Style is one text style.
type Style string

const (
	Bold   Style = "1"
	Dim    Style = "2"
	Red    Style = "31"
	Green  Style = "32"
	Yellow Style = "33"
	Blue   Style = "94"
	Cyan   Style = "36"
	Alert  Style = "1;31"
	Brand  Style = "1;94"
	Accent Style = "1;36"
)

// Out is where messages go. IsTerminal and Color describe it.
var (
	Out        io.Writer = os.Stderr
	IsTerminal           = isatty.IsTerminal(os.Stderr.Fd())
	Color                = IsTerminal && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb" && enableANSI()
)

var logFile io.Writer

// LogTo also writes every message to w, without color.
func LogTo(w io.Writer) { logFile = w }

var ansiRe = regexp.MustCompile("\x1b\\[[0-9;]*m")

// Writer sends finished text to the terminal and to the log.
type Writer struct{}

func (Writer) Write(b []byte) (int, error) {
	if logFile != nil {
		_, _ = logFile.Write(ansiRe.ReplaceAll(b, nil))
	}
	return Out.Write(b)
}

// Print prints text that is already styled and cleaned.
func Print(s string) { _, _ = io.WriteString(Writer{}, s) }

// ErrorPrefix starts the last line of a command that failed.
func ErrorPrefix() string { return Paint(Alert, "Error:") }

// ErrorWriter is for error lines written by other code. Such a line can hold text from a server,
// so everything after ErrorPrefix is cleaned.
type ErrorWriter struct{}

func (ErrorWriter) Write(b []byte) (int, error) {
	s, prefix := string(b), ""
	if strings.HasPrefix(s, ErrorPrefix()) {
		prefix, s = ErrorPrefix(), s[len(ErrorPrefix()):]
	}
	Print(prefix + Clean(s))
	return len(b), nil
}

// Paint returns s in the given style, or s itself when color is off.
func Paint(st Style, s string) string {
	if !Color || s == "" {
		return s
	}
	return "\x1b[" + string(st) + "m" + s + "\x1b[0m"
}

var markers = map[string]Style{"[+]": Green, "[*]": Blue, "[!]": Yellow, "[-]": Red}

// Printf prints a message such as "[+] Saved %s\n" and colors its marker. Control characters are
// replaced: names and error texts come from the directory, and an escape sequence in one could
// rewrite what the terminal shows.
func Printf(format string, args ...any) {
	s := Clean(fmt.Sprintf(format, args...))
	if len(s) > 3 {
		if st, ok := markers[s[:3]]; ok {
			body := s[3:]
			if s[:3] == "[*]" { // progress: quieter than results
				text := strings.TrimRight(body, "\n")
				body = Paint(Dim, text) + body[len(text):]
			}
			s = Paint(st, s[:3]) + body
		}
	}
	Print(s)
}

// Println is Printf for a finished line.
func Println(s string) { Printf("%s\n", s) }

// Clean replaces control characters, except newline and tab, and the characters that reverse the
// direction of text. Carriage returns and the zero byte Active Directory puts at the end of its
// error messages are dropped.
func Clean(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return r
		case r == '\r' || r == 0:
			return -1
		case unicode.IsControl(r), r >= '\u202a' && r <= '\u202e', r >= '\u2066' && r <= '\u2069':
			return '?'
		}
		return r
	}, s)
}

// Wrap breaks s into lines of at most width characters, at spaces.
func Wrap(s string, width int) []string {
	var lines []string
	cur := ""
	for _, w := range strings.Fields(s) {
		if cur != "" && utf8.RuneCountInString(cur)+1+utf8.RuneCountInString(w) > width {
			lines = append(lines, cur)
			cur = ""
		}
		if cur != "" {
			cur += " "
		}
		cur += w
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	return lines
}

// logo is the name in block letters: "KEYLINE" and "AD", drawn in two colors.
var logo = [6][2]string{
	{"██╗  ██╗███████╗██╗   ██╗██╗     ██╗███╗   ██╗███████╗", " █████╗ ██████╗ "},
	{"██║ ██╔╝██╔════╝╚██╗ ██╔╝██║     ██║████╗  ██║██╔════╝", "██╔══██╗██╔══██╗"},
	{"█████╔╝ █████╗   ╚████╔╝ ██║     ██║██╔██╗ ██║█████╗  ", "███████║██║  ██║"},
	{"██╔═██╗ ██╔══╝    ╚██╔╝  ██║     ██║██║╚██╗██║██╔══╝  ", "██╔══██║██║  ██║"},
	{"██║  ██╗███████╗   ██║   ███████╗██║██║ ╚████║███████╗", "██║  ██║██████╔╝"},
	{"╚═╝  ╚═╝╚══════╝   ╚═╝   ╚══════╝╚═╝╚═╝  ╚═══╝╚══════╝", "╚═╝  ╚═╝╚═════╝ "},
}

// logoWidth is the logo with its margin. A narrower window gets the name as plain text.
const logoWidth = 74

var solidRe = regexp.MustCompile("█+|[^█ ]+")

// paintLogo draws the solid part of the letters in st and their shadow dimmed.
func paintLogo(st Style, s string) string {
	return solidRe.ReplaceAllStringFunc(s, func(run string) string {
		if strings.HasPrefix(run, "█") {
			return Paint(st, run)
		}
		return Paint(Dim+";"+st, run)
	})
}

// Banner prints the logo and version. It prints nothing when standard error is not a terminal, so
// logs do not start with it.
func Banner(version string) {
	if !IsTerminal {
		return
	}
	_, _ = io.WriteString(Out, banner(version, columns()))
}

func banner(version string, width int) string {
	var b strings.Builder
	b.WriteString("\n")
	if width > 0 && width < logoWidth {
		b.WriteString("  " + Paint(Brand, "KEYLINE") + Paint(Accent, "AD") + "\n")
	} else {
		for _, l := range logo {
			b.WriteString("  " + paintLogo(Blue, l[0]) + paintLogo(Cyan, l[1]) + "\n")
		}
	}
	b.WriteString("  " + Paint(Bold, "Active Directory security audit") + "  " + Paint(Dim, version) + "\n\n")
	return b.String()
}
