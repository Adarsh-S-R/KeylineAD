//go:build !windows

package term

import (
	"os"

	"golang.org/x/sys/unix"
)

func enableANSI() bool { return true }

// columns is the width of the terminal, or 0 when it is not known.
func columns() int {
	ws, err := unix.IoctlGetWinsize(int(os.Stderr.Fd()), unix.TIOCGWINSZ)
	if err != nil {
		return 0
	}
	return int(ws.Col)
}
