package collector

import (
	"errors"
	"net"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
)

// Limits of the share search, per host. It reads small text files only; a host that reaches a
// limit is recorded as partly searched.
const (
	shareMaxDepth    = 8
	shareMaxListed   = 50000
	shareMaxRead     = 5000
	shareMaxFileSize = 1 << 20
	shareMaxBytes    = 256 << 20
	shareMaxFindings = 200
	shareHostBudget  = 10 * time.Minute
	shareWorkers     = 16
)

// shareTextExts are file types that hold readable text. Files without an extension are read when
// their name suggests credentials or keys.
var shareTextExts = map[string]bool{
	".txt": true, ".md": true, ".csv": true, ".tsv": true, ".log": true, ".ini": true, ".inf": true,
	".cfg": true, ".conf": true, ".config": true, ".cnf": true, ".properties": true, ".env": true,
	".xml": true, ".json": true, ".yml": true, ".yaml": true, ".toml": true, ".sql": true, ".reg": true,
	".rdp": true, ".rdg": true, ".ps1": true, ".psm1": true, ".psd1": true, ".bat": true, ".cmd": true,
	".vbs": true, ".kix": true, ".py": true, ".sh": true, ".php": true, ".asp": true, ".aspx": true,
	".key": true, ".pem": true, ".old": true, ".bak": true,
}

var (
	driveShareRe = regexp.MustCompile(`(?i)^[a-z]\$$`)
	shareKeyRe   = regexp.MustCompile(`(?i)^(?:id_(?:rsa|dsa|ecdsa|ed25519)|\.env.*|\.pgpass|\.netrc)$`)
)

func shareWantsFile(name string) bool {
	return shareTextExts[strings.ToLower(path.Ext(name))] || shareKeyRe.MatchString(name) ||
		(path.Ext(name) == "" && model.FileNameSuggestsCredentials(name))
}

// shareAccounts maps a name found in a file to an enabled account of the domain.
func shareAccounts(data *model.ScanData) func(string) string {
	m := map[string]string{}
	for _, a := range data.Accounts {
		if a.IsEnabled {
			m[strings.ToLower(a.SAMAccountName)] = a.SAMAccountName
		}
	}
	return func(n string) string { return m[strings.ToLower(n)] }
}

type shareWalk struct {
	account   func(string) string
	listed    int
	read      int
	bytes     int
	denied    int
	truncated bool
	findings  []model.ShareFinding
}

// failed records why something could not be opened: not allowed to, or anything else (a time
// limit, a dropped connection), which leaves the search incomplete.
func (w *shareWalk) failed(err error) {
	switch {
	case os.IsPermission(err), errors.Is(err, os.ErrPermission):
		w.denied++
	case os.IsNotExist(err), errors.Is(err, os.ErrNotExist): // removed meanwhile
	default:
		w.truncated = true
	}
}

// searchShare walks one mounted share breadth first and reads its text files.
func (w *shareWalk) searchShare(fs remoteFS, host, share string) (readable bool) {
	type dir struct {
		p     string
		depth int
	}
	queue := []dir{{".", 0}}
	for len(queue) > 0 {
		d := queue[0]
		queue = queue[1:]
		infos, err := fs.ReadDir(d.p)
		if err != nil {
			w.failed(err)
			continue
		}
		readable = true
		// Files named like a place for passwords first, so a limit costs the least.
		sort.SliceStable(infos, func(i, j int) bool {
			return model.FileNameSuggestsCredentials(infos[i].Name()) && !model.FileNameSuggestsCredentials(infos[j].Name())
		})
		for _, fi := range infos {
			name := fi.Name()
			if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `\/`) {
				continue
			}
			if w.listed++; w.listed > shareMaxListed {
				w.truncated = true
				return readable
			}
			p := path.Join(d.p, name)
			if fi.IsDir() {
				if d.depth+1 > shareMaxDepth {
					w.truncated = true
					continue
				}
				queue = append(queue, dir{p, d.depth + 1})
				continue
			}
			if !shareWantsFile(name) || fi.Size() == 0 || fi.Size() > shareMaxFileSize {
				continue
			}
			if w.read >= shareMaxRead || w.bytes+int(fi.Size()) > shareMaxBytes || len(w.findings) >= shareMaxFindings {
				w.truncated = true
				return readable
			}
			b, err := fs.ReadFile(p)
			if err != nil {
				w.failed(err)
				continue
			}
			w.read++
			w.bytes += len(b)
			w.searchFile(fs, host, share, p, b)
		}
	}
	return readable
}

func (w *shareWalk) searchFile(fs remoteFS, host, share, p string, b []byte) {
	s := &model.FileScanner{Name: p, Script: isScriptFile(p), Account: w.account}
	var readers []string
	perAccount := map[string]bool{}
	n := 0
	for i, line := range strings.Split(decodeScript(b), "\n") {
		c, ok := s.Line(line)
		if !ok || perAccount[c.Account+"\x00"+c.Secret] {
			continue
		}
		perAccount[c.Account+"\x00"+c.Secret] = true
		if n == 0 {
			readers = shareFileReaders(fs, p)
		}
		// One file can hold hundreds (an export, a hash dump); the first few say enough.
		if n++; n > 20 || len(w.findings) >= shareMaxFindings {
			return
		}
		w.findings = append(w.findings, model.ShareFinding{Host: host, Share: share, Path: p, LineNum: i + 1,
			Reason: c.Reason, Secret: model.MaskSecret(c.Secret), Account: c.Account, Readers: readers})
	}
}

// shareFileReaders returns the SIDs the file's NTFS permissions let read it.
func shareFileReaders(fs remoteFS, p string) []string {
	sr, ok := fs.(sdReader)
	if !ok {
		return nil
	}
	raw, err := sr.ReadSD(p)
	if err != nil {
		return nil
	}
	_, _, aces, err := acl.ParseSecurityDescriptor(raw)
	if err != nil {
		return nil
	}
	denied := map[string]bool{}
	var out []string
	for _, a := range aces {
		reads := a.AccessMask&(0x1|0x80000000|0x10000000) != 0 // FILE_READ_DATA, GENERIC_READ, GENERIC_ALL
		if !reads || a.InheritOnly {
			continue
		}
		if !a.IsAllow {
			denied[a.PrincipalSID] = true
		} else if !denied[a.PrincipalSID] {
			denied[a.PrincipalSID] = true // listed once
			out = append(out, a.PrincipalSID)
		}
	}
	sort.Strings(out)
	return out
}

// SearchShares looks for passwords in small text files on the shares of every reachable DC and
// domain computer, reading only what the scan account can open. Passwords are stored masked and
// are never tried. SYSVOL, NETLOGON and administrative shares are left out.
func SearchShares(data *model.ScanData, cfg model.ScanConfig) *model.ShareSearch {
	out := &model.ShareSearch{}
	hosts := shareHosts(data, cfg)
	out.Hosts = len(hosts)
	account := shareAccounts(data)
	var mu sync.Mutex
	var wg sync.WaitGroup
	ch := make(chan string)
	for i := 0; i < min(shareWorkers, len(hosts)); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for h := range ch {
				r := searchHostShares(h, cfg, account)
				mu.Lock()
				out.Reached += r.Reached
				out.Shares += r.Shares
				out.Files += r.Files
				out.Denied += r.Denied
				out.Truncated = append(out.Truncated, r.Truncated...)
				out.Findings = append(out.Findings, r.Findings...)
				mu.Unlock()
			}
		}()
	}
	for _, h := range hosts {
		ch <- h
	}
	close(ch)
	wg.Wait()
	sort.Strings(out.Truncated)
	sort.SliceStable(out.Findings, func(i, j int) bool {
		a, b := out.Findings[i], out.Findings[j]
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		if a.Share != b.Share {
			return a.Share < b.Share
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		return a.LineNum < b.LineNum
	})
	return out
}

func shareHosts(data *model.ScanData, cfg model.ScanConfig) []string {
	var hosts []string
	seen := map[string]bool{}
	add := func(h string) {
		if k := strings.ToLower(h); k != "" && !seen[k] {
			seen[k] = true
			hosts = append(hosts, h)
		}
	}
	dcDN := map[string]bool{}
	for _, dc := range data.DCs {
		dcDN[strings.ToLower(dc.DN)] = true
		if !dc.AzureADKerberos {
			add(resolveSweepHost(dc.Hostname, "", cfg.Server, cfg.Domain))
		}
	}
	for _, c := range data.Computers {
		if c.IsEnabled && !dcDN[strings.ToLower(c.DN)] {
			add(resolveSweepHost(c.DNSHostName, c.Name, "", cfg.Domain))
		}
	}
	return hosts
}

func searchHostShares(host string, cfg model.ScanConfig, account func(string) string) model.ShareSearch {
	var out model.ShareSearch
	if conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, "445"), 2*time.Second); err != nil {
		return out
	} else {
		conn.Close()
	}
	sess, err := dialAuthSMBFor(host, cfg, 10*time.Second, shareHostBudget)
	if err != nil {
		return out
	}
	defer sess.Logoff()
	names, err := sess.ListSharenames()
	if err != nil {
		return out
	}
	out.Reached = 1
	w := &shareWalk{account: account}
	start := time.Now()
	for _, name := range names {
		if defaultShares[strings.ToLower(name)] || driveShareRe.MatchString(name) {
			continue
		}
		share, err := sess.Mount(name)
		if err != nil {
			w.failed(err)
			continue
		}
		if w.searchShare(smbShareFS{share}, host, name) {
			out.Shares++
		}
		share.Umount()
	}
	if w.truncated || time.Since(start) >= shareHostBudget {
		out.Truncated = []string{host}
	}
	out.Files, out.Denied, out.Findings = w.read, w.denied, w.findings
	return out
}
