package model

import "strings"

// ScriptLineMask returns what may be kept of a stored LogonScriptCredential.Line. From v0.4.1 on
// the field holds MaskSecret output only ("", "********" or one character and seven stars), and
// that is returned as is. v0.4.0 stored the whole script line with one secret masked; the line
// can hold a second secret or the rest of the first, so only the mask found in it is kept, or
// "********" when none is found.
func ScriptLineMask(line string) string {
	r := []rune(line)
	if len(r) == 0 || (len(r) == 8 && strings.Trim(string(r[1:]), "*") == "") {
		return line
	}
	const seven = "*******"
	for i := 0; i+len(seven) <= len(r); i++ {
		if string(r[i:i+len(seven)]) != seven {
			continue
		}
		n := len(seven)
		for i+n < len(r) && r[i+n] == '*' {
			n++
		}
		if n == len(seven) && i > 0 {
			return string(r[i-1]) + seven
		}
		break
	}
	return "********"
}
