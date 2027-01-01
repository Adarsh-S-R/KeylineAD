package collector

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"slices"
	"strings"
	"syscall"

	smb2 "github.com/cloudsoda/go-smb2"
)

// SysvolGaps says what is missing from a read of SYSVOL: files and folders that exist but could
// not be read (access denied, a connection that broke, a file over the size limit), and files the
// copy left out at its total size limit. A file that is not there is no gap.
type SysvolGaps struct {
	Unread int    // files and folders that could not be read; not those cut by the total limit
	First  string // the first of them, relative to SYSVOL\<domain>, and why
	Lost   bool   // the connection broke there, and nothing after it was tried
	// Beyond is the first place where scripts were left out because there are too many folders
	// inside each other, or too many scripts, and which limit that was.
	Beyond string

	Policy   bool     // policy files of a GPO are missing
	GPOs     []string // those GPOs, by folder name ({GUID})
	Scripts  bool     // GPO scripts are missing
	Netlogon bool     // NETLOGON scripts are missing
	Listing  bool     // not known for every policy folder whether it exists or has a GPO
	// Folders are the GPO folders ({GUID}, lower case) that could not be opened: true when the
	// folder is known to exist.
	Folders map[string]bool
}

// sysvolKind is the kind of files a gap concerns.
type sysvolKind int

const (
	sysvolFolders sysvolKind = iota // the list of policy folders, no files
	sysvolPolicy
	sysvolScript
	sysvolNetlogon
)

// miss records that files of a kind are missing; guid names the GPO folder for sysvolPolicy.
func (g *SysvolGaps) miss(kind sysvolKind, guid string) {
	switch kind {
	case sysvolPolicy:
		g.Policy = true
		if guid != "" && !slices.Contains(g.GPOs, guid) {
			g.GPOs = append(g.GPOs, guid)
		}
	case sysvolScript:
		g.Scripts = true
	case sysvolNetlogon:
		g.Netlogon = true
	}
}

// beyond records scripts left out at a limit. rel is a path below SYSVOL\<domain>.
func (g *SysvolGaps) beyond(kind sysvolKind, rel, limit string) {
	g.miss(kind, "")
	if g.Beyond == "" {
		g.Beyond = fmt.Sprintf("%s (%s)", strings.ReplaceAll(rel, "/", `\`), limit)
	}
}

// unread counts a file or folder that could not be read. rel is its path below SYSVOL\<domain>.
func (g *SysvolGaps) unread(rel string, err error) {
	g.Unread++
	if g.First == "" {
		g.First = strings.ReplaceAll(rel, "/", `\`) + ": " + sysvolErrText(err)
	}
}

func (g *SysvolGaps) folder(guid string, exists bool) {
	if g.Folders == nil {
		g.Folders = map[string]bool{}
	}
	g.Folders[strings.ToLower(guid)] = exists
	if !exists {
		g.Listing = true
	}
}

// Add merges what another read of the same SYSVOL missed.
func (g *SysvolGaps) Add(o SysvolGaps) {
	g.Unread += o.Unread
	if g.First == "" {
		g.First = o.First
	}
	g.Lost = g.Lost || o.Lost
	if g.Beyond == "" {
		g.Beyond = o.Beyond
	}
	for _, guid := range o.GPOs {
		g.miss(sysvolPolicy, guid)
	}
	g.Policy = g.Policy || o.Policy
	g.Scripts = g.Scripts || o.Scripts
	g.Netlogon = g.Netlogon || o.Netlogon
	g.Listing = g.Listing || o.Listing
	if g.Folders == nil {
		g.Folders = map[string]bool{}
	}
	maps.Copy(g.Folders, o.Folders)
}

var errSysvolFileSize = fmt.Errorf("larger than %d MB", maxSysvolFile>>20)

// sysvolErrText is the reason of err without the path, which can name the temporary copy.
func sysvolErrText(err error) string {
	if errors.Is(err, os.ErrPermission) {
		return "access denied"
	}
	var pe *os.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	return err.Error()
}

// sysvolMissing reports whether err says that a file or folder is not there.
func sysvolMissing(err error) bool {
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return true
	}
	var re *smb2.ResponseError
	if errors.As(err, &re) {
		switch re.Code {
		case 0xC000000F, 0xC0000056, 0xC0000103: // NO_SUCH_FILE, DELETE_PENDING, NOT_A_DIRECTORY
			return true
		}
	}
	return false
}

// sysvolConnLost reports whether err means that the server no longer answers.
func sysvolConnLost(err error) bool {
	var te *smb2.TransportError
	var ne net.Error
	return errors.As(err, &te) || errors.As(err, &ne) || errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}
