package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/api"
	"github.com/Adarsh-S-R/KeylineAD/internal/checks"
	"github.com/Adarsh-S-R/KeylineAD/internal/collector"
	"github.com/Adarsh-S-R/KeylineAD/internal/graph"
	"github.com/Adarsh-S-R/KeylineAD/internal/input"
	"github.com/Adarsh-S-R/KeylineAD/internal/model"
	"github.com/Adarsh-S-R/KeylineAD/internal/output"
	"github.com/Adarsh-S-R/KeylineAD/internal/scoring"
	"github.com/Adarsh-S-R/KeylineAD/internal/simulate"
	"github.com/Adarsh-S-R/KeylineAD/internal/store"
	"github.com/spf13/cobra"
)

var version = "dev"

// newScanID builds a scan ID that two scans cannot collide on even when launched in the same
// second (easy to do in automation): the store upserts on scan_id, so a collision silently
// replaces an earlier scan and its findings/graph rows. A random suffix, not just a finer clock,
// is used because it stays collision-resistant regardless of clock resolution or how many scans
// run concurrently.
func newScanID(prefix string) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s-%d-%s", prefix, time.Now().Unix(), hex.EncodeToString(b[:]))
}

func main() {
	if err := rootCmd().Execute(); err != nil {
		os.Exit(1)
	}
}

func rootCmd() *cobra.Command {
	var aiBrief bool
	root := &cobra.Command{
		Use:     "kad",
		Version: version,
		Short:   "KeylineAD (kad) - Active Directory posture & attack-graph workbench",
		Long:    "KeylineAD (kad): open-source Active Directory security audit, BloodHound CE export, SQLite store, and local web UI.",
		PersistentPreRun: func(cmd *cobra.Command, args []string) {
			if aiBrief {
				_ = os.Setenv("KEYLINEAD_AI_REPORT", "1")
			}
		},
	}
	root.PersistentFlags().BoolVar(&aiBrief, "ai-brief", false, "Add an AI-written executive brief to HTML/PDF reports (sends the domain name, score and built-in rule names to Google Gemini; needs GEMINI_API_KEY; never sends custom findings or directory data)")
	root.AddCommand(scanCmd())
	root.AddCommand(analyzeCmd())
	root.AddCommand(importCmd())
	root.AddCommand(uiCmd())
	root.AddCommand(scansCmd())
	root.AddCommand(reportCmd())
	return root
}

func scanCmd() *cobra.Command {
	cfg := &model.ScanConfig{}
	var (
		outFile   string
		format    string
		profile   string
		dbPath    string
		tlsVerify bool
	)

	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Run an AD security scan",
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.SilenceUsage = true
			cfg.PasswordSet = cmd.Flags().Changed("password")
			switch profile {
			case "passive":
				cfg.Profile = model.ProfilePassive
			case "full":
				cfg.Profile = model.ProfileFull
			default:
				profile = "standard"
				cfg.Profile = model.ProfileStandard
			}
			cfg.TLSVerify = tlsVerify

			fmt.Fprintf(os.Stderr, "[*] Connecting to %s...\n", cfg.Domain)
			client, err := collector.Connect(cfg)
			if err != nil {
				return fmt.Errorf("connect: %w", err)
			}
			defer client.Close()

			fmt.Fprintf(os.Stderr, "[*] Collecting domain data (profile=%s)...\n", profile)
			data, err := collect(client, cfg)
			if err != nil {
				return fmt.Errorf("collect: %w", err)
			}

			acl.ResolveScanPrincipals(data)

			fmt.Fprintf(os.Stderr, "[*] Running %d checks...\n", len(checks.Registry))
			results := checks.RunAll(data)
			score, scoreOK := scoring.Evaluate(results)
			summary := scoring.Summarize(results)

			fqdn := cfg.Domain
			if data.Domain != nil && data.Domain.FQDN != "" {
				fqdn = data.Domain.FQDN
			}
			sr := &model.ScanResult{
				ScanID:    newScanID("KL"),
				ScannedAt: time.Now().UTC(),
				Domain:    fqdn,
				Score:     score,
				Summary:   summary,
				Checks:    results,
				ScanData:  data,
				// ScoreAvailable: false means no rule could be evaluated (shown as N/A).
				ScoreAvailable: scoreOK,
			}

			g := graph.Build(data)
			fmt.Fprintln(os.Stderr, goSummaryLine(sr, g))

			if dbPath != "" {
				st, err := store.Open(dbPath)
				if err != nil {
					return fmt.Errorf("open sqlite %s: %w", dbPath, err)
				}
				if err := st.SaveScan(sr, g, profile, "cli"); err != nil {
					_ = st.Close()
					return fmt.Errorf("save sqlite: %w", err)
				}
				_ = st.Close()
				fmt.Fprintf(os.Stderr, "[+] Scan %s persisted to %s\n", sr.ScanID, dbPath)
			}

			switch strings.ToLower(format) {
			case "json":
				if outFile == "report.html" {
					outFile = "scan.json"
				}
				return output.WriteJSON(sr, outFile)
			case "pdf":
				if outFile == "report.html" {
					outFile = "report.pdf"
				}
				return output.WritePDF(sr, data, g, outFile)
			case "bloodhound", "bh":
				if outFile == "report.html" {
					outFile = "bloodhound.zip"
				}
				return output.WriteBloodHound(data, outFile)
			case "sqlite", "none":
				return nil
			default:
				return output.WriteHTML(sr, data, g, outFile)
			}
		},
	}

	cmd.Flags().StringVarP(&cfg.Domain, "domain", "d", "", "Target domain FQDN (required)")
	cmd.Flags().StringVarP(&cfg.Server, "server", "s", "", "DC IP or FQDN")
	cmd.Flags().StringVarP(&cfg.Username, "username", "u", "", "Username")
	cmd.Flags().StringVarP(&cfg.Password, "password", "p", "", "Password")
	cmd.Flags().StringVar(&cfg.NTHash, "nthash", "", "NT hash for pass-the-hash")
	cmd.Flags().StringVar(&cfg.CCachePath, "ccache", "", "Kerberos .ccache path")
	cmd.Flags().StringVarP(&outFile, "output", "o", "report.html", "Output file")
	cmd.Flags().StringVarP(&format, "format", "f", "html", "Output format: html|pdf|json|bloodhound|sqlite")
	cmd.Flags().StringVar(&profile, "profile", "standard", "Scan profile: passive|standard|full")
	cmd.Flags().StringVar(&dbPath, "db", "keylinead.db", "SQLite database path (empty to disable)")
	cmd.Flags().StringVar(&cfg.SysvolPath, "sysvol", "", "Local path to a copy/mount of SYSVOL\\<domain> (enables GPP cpassword, GptTmpl.inf, registry.pol checks)")
	cmd.Flags().BoolVar(&cfg.AllACLs, "all-acls", false, "Collect DACLs for every user, group and computer (larger scan; enables multi-hop ACL attack paths)")
	cmd.Flags().BoolVar(&cfg.SweepHosts, "sweep-hosts", false, "Sweep reachable computers over SMB (445/tcp) for active sessions, local Admin/RDP/WinRM/DCOM groups, and cleartext AutoLogon registry credentials; also probes VNC (5900/tcp), SNMP default community (161/udp), FTP anonymous login (21/tcp), Telnet (23/tcp), outdated/weak SSH banners (22/tcp), and unauthenticated Redis (6379/tcp) / MongoDB (27017/tcp) reachability - these unauthenticated protocol probes run even with no domain credential supplied")
	cmd.Flags().BoolVar(&cfg.RevealSecrets, "reveal-secrets", false, "Store the real plaintext AutoLogon password found by --sweep-hosts in the scan data/exports instead of a redacted placeholder (handle the resulting .db/.json/.html/.pdf as highly sensitive)")
	cmd.Flags().BoolVar(&tlsVerify, "tls-verify", true, "Verify the DC's TLS certificate on LDAPS (disable only against a lab DC with a self-signed/untrusted cert)")
	cmd.Flags().BoolVar(&cfg.InsecureLDAP, "insecure-ldap", false, "Allow a password bind to fall back to plaintext LDAP:389 (and --profile full's signing probe to bind with a password over it) when LDAPS:636 is unreachable; without this, those paths fail instead of sending the password unencrypted")
	_ = cmd.MarkFlagRequired("domain")
	return cmd
}

func analyzeCmd() *cobra.Command {
	var (
		dbPath  string
		outFile string
		format  string
	)
	cmd := &cobra.Command{
		Use:   "analyze [raw_scandata.json]",
		Short: "Evaluate raw ScanData JSON locally, build attack graph, and store in SQLite",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.SilenceUsage = true
			b, err := os.ReadFile(args[0])
			if err != nil {
				return err
			}
			// Accept both shapes: a raw ScanData document, and a full ScanResult - what
			// `kad scan -f json`/`kad analyze -f json` actually write (their "ScanData" field
			// export name notwithstanding) - by unwrapping its nested ScanData field.
			var data model.ScanData
			var wrapped struct {
				ScanData *model.ScanData
			}
			if err := json.Unmarshal(b, &wrapped); err == nil && wrapped.ScanData != nil {
				data = *wrapped.ScanData
			} else if err := json.Unmarshal(b, &data); err != nil {
				return fmt.Errorf("parse ScanData/ScanResult JSON: %w", err)
			}
			acl.ResolveScanPrincipals(&data)
			results := checks.RunAll(&data)
			score, scoreOK := scoring.Evaluate(results)
			summary := scoring.Summarize(results)

			dom := "unknown.local"
			if data.Domain != nil && data.Domain.FQDN != "" {
				dom = data.Domain.FQDN
			}
			sr := &model.ScanResult{
				ScanID:         newScanID("KL"),
				ScannedAt:      time.Now().UTC(),
				Domain:         dom,
				Score:          score,
				ScoreAvailable: scoreOK,
				Summary:        summary,
				Checks:         results,
				ScanData:       &data,
			}
			g := graph.Build(&data)
			fmt.Fprintln(os.Stderr, goSummaryLine(sr, g))

			if dbPath != "" {
				st, err := store.Open(dbPath)
				if err != nil {
					return err
				}
				if err := st.SaveScan(sr, g, "analyzed", "cli-analyze"); err != nil {
					_ = st.Close()
					return err
				}
				_ = st.Close()
				fmt.Fprintf(os.Stderr, "[+] Scan %s saved to %s\n", sr.ScanID, dbPath)
			}

			if outFile == "" {
				if dbPath != "" {
					return nil
				}
				// Nothing stored and no output named: write the HTML report rather than
				// silently discarding the analysis.
				outFile = "report.html"
				format = "html"
			}
			switch strings.ToLower(format) {
			case "bloodhound", "bh":
				return output.WriteBloodHound(&data, outFile)
			case "pdf":
				return output.WritePDF(sr, &data, g, outFile)
			case "json":
				return output.WriteJSON(sr, outFile)
			default:
				return output.WriteHTML(sr, &data, g, outFile)
			}
		},
	}
	cmd.Flags().StringVar(&dbPath, "db", "keylinead.db", "SQLite database path (empty to skip storing; then -o defaults to report.html)")
	cmd.Flags().StringVarP(&outFile, "output", "o", "", "Optional export path")
	cmd.Flags().StringVarP(&format, "format", "f", "html", "Optional export format: html|pdf|json|bloodhound")
	return cmd
}

func importCmd() *cobra.Command {
	var dbPath string
	cmd := &cobra.Command{
		Use:   "import [sharphound.zip|bloodhound.json]",
		Short: "Import a SharpHound / BloodHound CE archive into SQLite for Cypher & graph analysis",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.SilenceUsage = true
			f, err := os.Open(args[0])
			if err != nil {
				return err
			}
			defer f.Close()
			info, err := f.Stat()
			if err != nil {
				return err
			}

			var data *model.ScanData
			if strings.HasSuffix(strings.ToLower(args[0]), ".zip") {
				data, err = input.ImportBloodHoundZip(f, info.Size())
			} else {
				raw, readErr := os.ReadFile(args[0])
				if readErr != nil {
					return readErr
				}
				data, err = input.ImportBloodHoundJSON(raw)
			}
			if err != nil {
				return err
			}

			results := checks.RunAll(data)
			score, scoreOK := scoring.Evaluate(results)
			summary := scoring.Summarize(results)
			dom := "bh-import.local"
			if data.Domain != nil && data.Domain.FQDN != "" {
				dom = data.Domain.FQDN
			}
			sr := &model.ScanResult{
				ScanID:         newScanID("BH"),
				ScannedAt:      time.Now().UTC(),
				Domain:         dom,
				Score:          score,
				ScoreAvailable: scoreOK,
				Summary:        summary,
				Checks:         results,
				ScanData:       data,
			}
			g := graph.Build(data)
			st, err := store.Open(dbPath)
			if err != nil {
				return err
			}
			defer st.Close()
			if err := st.SaveScan(sr, g, "bloodhound", "cli-import"); err != nil {
				return err
			}
			fmt.Fprintf(os.Stderr, "[+] Imported %s -> scan %s\n", args[0], sr.ScanID)
			fmt.Fprintln(os.Stderr, goSummaryLine(sr, g))
			return nil
		},
	}
	cmd.Flags().StringVar(&dbPath, "db", "keylinead.db", "SQLite database path")
	return cmd
}

// isLoopbackListenAddr reports whether addr (host:port) only accepts local connections. An empty
// or unparseable host (e.g. "0.0.0.0:8080", ":8080") is treated as non-loopback.
func isLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func uiCmd() *cobra.Command {
	var (
		dbPath string
		listen string
	)
	cmd := &cobra.Command{
		Use:   "ui",
		Short: "Start local KeylineAD Web UI & Analysis REST API",
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.SilenceUsage = true
			if !isLoopbackListenAddr(listen) && os.Getenv("KEYLINEAD_ALLOW_REMOTE") != "1" {
				return fmt.Errorf(
					"refusing to bind %q: the API has no authentication and includes destructive "+
						"operations (delete/clear scans, edit findings) and a push endpoint that will "+
						"POST scan data to any caller-supplied http(s) URL; anyone who can reach this "+
						"address has full control. Put it behind your own auth/reverse proxy, or set "+
						"KEYLINEAD_ALLOW_REMOTE=1 to bind anyway", listen)
			}
			st, err := store.Open(dbPath)
			if err != nil {
				return err
			}
			defer st.Close()

			srv := api.NewServer(st, api.AllowedHostsForListen(listen)...)
			httpSrv := &http.Server{
				Addr:              listen,
				Handler:           srv.Handler(),
				ReadHeaderTimeout: 10 * time.Second,
				ReadTimeout:       2 * time.Minute,
				WriteTimeout:      5 * time.Minute,
			}

			fmt.Fprintf(os.Stderr, "[+] KeylineAD UI + API listening on http://%s (db=%s)\n", listen, dbPath)
			fmt.Fprintf(os.Stderr, "[*] Over SSH jumpbox, forward locally: ssh -L 8080:%s <user>@<jumpbox>\n", listen)
			if hosts := srv.AllowedHosts(); len(hosts) > 0 {
				fmt.Fprintf(os.Stderr, "[*] Accepting Host headers: loopback, %s\n", strings.Join(hosts, ", "))
			}
			return httpSrv.ListenAndServe()
		},
	}
	cmd.Flags().StringVar(&dbPath, "db", "keylinead.db", "SQLite database path")
	cmd.Flags().StringVar(&listen, "listen", "127.0.0.1:8080", "HTTP listen address")
	return cmd
}

func scansCmd() *cobra.Command {
	var dbPath string
	cmd := &cobra.Command{
		Use:   "scans",
		Short: "Manage, diff, and export stored SQLite scans",
	}
	cmd.PersistentFlags().StringVar(&dbPath, "db", "keylinead.db", "SQLite database path")

	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List stored scans",
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.SilenceUsage = true
			st, err := store.Open(dbPath)
			if err != nil {
				return err
			}
			defer st.Close()
			scans, err := st.ListScans()
			if err != nil {
				return err
			}
			if len(scans) == 0 {
				fmt.Println("No scans stored.")
				return nil
			}
			for _, m := range scans {
				score := fmt.Sprintf("%3d", m.Score)
				if !m.ScoreAvailable {
					score = "N/A"
				}
				fmt.Printf("%-20s  %-22s  Score:%s  Vuln:%3d  Paths:%3d  %s\n",
					m.ScanID, m.Domain, score, m.Summary.Vulnerable, m.PathCount, m.ScannedAt.Format("2006-01-02 15:04"))
			}
			return nil
		},
	}

	diffCmd := &cobra.Command{
		Use:   "diff [oldScanID] [newScanID]",
		Short: "Compare two scans for score and path drift",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.SilenceUsage = true
			st, err := store.Open(dbPath)
			if err != nil {
				return err
			}
			defer st.Close()
			d, err := st.DiffScans(args[0], args[1])
			if err != nil {
				return err
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(d)
		},
	}

	var simFix []string
	var simTop int
	simCmd := &cobra.Command{
		Use:   "simulate [scanID]",
		Short: "Preview score and Tier-0 path changes if findings or choke points were fixed (read-only)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.SilenceUsage = true
			st, err := store.Open(dbPath)
			if err != nil {
				return err
			}
			defer st.Close()
			sr, g, _, err := st.GetScan(args[0])
			if err != nil {
				return err
			}
			res, err := simulate.Run(sr, g, simulate.Request{FixFindings: simFix, TopChokePoints: simTop})
			if err != nil {
				return err
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(res)
		},
	}
	simCmd.Flags().StringSliceVar(&simFix, "fix", nil, "Check test IDs to treat as fixed (repeatable)")
	simCmd.Flags().IntVar(&simTop, "choke-points", 0, "Also remove the N highest-impact choke-point edges")

	var expFmt, expOut string
	exportCmd := &cobra.Command{
		Use:   "export [scanID]",
		Short: "Export a stored scan to HTML, PDF, JSON, or BloodHound CE .zip",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.SilenceUsage = true
			st, err := store.Open(dbPath)
			if err != nil {
				return err
			}
			defer st.Close()
			sr, g, _, err := st.GetScan(args[0])
			if err != nil {
				return err
			}
			switch strings.ToLower(expFmt) {
			case "bloodhound", "bh":
				if expOut == "" {
					expOut = args[0] + "-bloodhound.zip"
				}
				return output.WriteBloodHound(sr.ScanData, expOut)
			case "json":
				if expOut == "" {
					expOut = args[0] + ".json"
				}
				return output.WriteJSON(sr, expOut)
			case "pdf":
				if expOut == "" {
					expOut = args[0] + ".pdf"
				}
				return output.WritePDF(sr, sr.ScanData, g, expOut)
			default:
				if expOut == "" {
					expOut = args[0] + ".html"
				}
				return output.WriteHTML(sr, sr.ScanData, g, expOut)
			}
		},
	}
	exportCmd.Flags().StringVarP(&expFmt, "format", "f", "bloodhound", "Export format: bloodhound|html|pdf|json")
	exportCmd.Flags().StringVarP(&expOut, "output", "o", "", "Output file path")

	cmd.AddCommand(listCmd, diffCmd, simCmd, exportCmd)
	return cmd
}

func reportCmd() *cobra.Command {
	var outFile string
	cmd := &cobra.Command{
		Use:   "report [scan.json]",
		Short: "Re-render an HTML report from a saved JSON scan",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.SilenceUsage = true
			return output.ReRenderHTML(args[0], outFile)
		},
	}
	cmd.Flags().StringVarP(&outFile, "output", "o", "report.html", "Output HTML path")
	return cmd
}

// goSummaryLine is the one-line result printed after analysis: score (or N/A), vulnerable
// rules and Tier-0 paths, saying when the kept path list is capped.
func goSummaryLine(sr *model.ScanResult, g *graph.Graph) string {
	paths := fmt.Sprint(g.Stats.TotalPaths)
	if g.Stats.PathsTruncated {
		paths = fmt.Sprintf("%d (first %d kept)", g.Stats.TotalPaths, len(g.Paths))
	}
	return fmt.Sprintf("[+] Score: %s | Vulnerable: %d of %d evaluated | Graph: %d nodes, %d edges, %s principal(s) with a Tier-0 path",
		scoring.Label(sr.Score, scoring.Available(sr)), sr.Summary.Vulnerable, sr.Summary.Vulnerable+sr.Summary.Secure,
		g.Stats.TotalNodes, g.Stats.TotalEdges, paths)
}

// collect runs all LDAP collectors (plus probes on full profile) and returns ScanData.
func collect(c *collector.Client, cfg *model.ScanConfig) (*model.ScanData, error) {
	data := &model.ScanData{RunDate: time.Now().UTC(), Version: version}
	logWarn := func(label string, err error) {
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] %s: %v\n", label, err)
		}
	}

	var err error
	di, err := c.CollectDomainInfo()
	if err != nil {
		return nil, fmt.Errorf("domain info: %w", err)
	}
	data.Domain = di
	if pp, lp, ppErr := c.CollectPasswordPolicy(); ppErr != nil {
		logWarn("domain password policy", ppErr)
	} else {
		di.PasswordPolicy, di.LockoutPolicy = pp, lp
	}

	c.CollectForestSettings(di)
	if data.DCs, err = c.CollectDomainControllers(); err != nil {
		return nil, fmt.Errorf("DCs: %w", err)
	}
	if data.Accounts, err = c.CollectAccounts(); err != nil {
		return nil, fmt.Errorf("accounts: %w", err)
	}
	if data.Computers, err = c.CollectComputers(); err != nil {
		return nil, fmt.Errorf("computers: %w", err)
	}
	if data.Groups, err = c.CollectGroups(); err != nil {
		return nil, fmt.Errorf("groups: %w", err)
	}
	if data.OUs, err = c.CollectOUs(); err != nil {
		return nil, fmt.Errorf("OUs: %w", err)
	}
	domLinks, siteLinks, linkErr := c.CollectGPLinkScope()
	logWarn("GPO link scope (domain/site gPLink)", linkErr)
	data.DomainGPLinks, data.SiteGPLinks = domLinks, siteLinks
	data.GPLinkScopeCollected = linkErr == nil
	if data.Trusts, err = c.CollectTrusts(); err != nil {
		return nil, fmt.Errorf("trusts: %w", err)
	}

	cas, templates, oidLinks, pubTpls, adcsErr := c.CollectADCS()
	logWarn("ADCS (no CA?)", adcsErr)
	data.CAs, data.CertTemplates, data.OIDLinksCollected, data.PublishedTemplatesCollected = cas, templates, oidLinks, pubTpls
	if len(cas) > 0 {
		ntauth, ntErr := c.CollectNTAuth()
		logWarn("NTAuth store", ntErr)
		data.NTAuthThumbprints, data.NTAuthCollected = ntauth, ntErr == nil
	}

	gpos, gpoErr := c.CollectGPOs()
	logWarn("GPOs", gpoErr)
	sysvolRoot := ""
	if cfg != nil {
		sysvolRoot = cfg.SysvolPath
		if sysvolRoot == "" && cfg.Profile != model.ProfilePassive && cfg.CCachePath == "" && cfg.Username != "" && len(gpos) > 0 {
			host := cfg.Server
			if host == "" {
				host = cfg.Domain
			}
			fmt.Fprintf(os.Stderr, "[*] Fetching SYSVOL policy files over SMB from %s...\n", host)
			root, cleanup, fetchErr := collector.FetchSYSVOL(cfg, host, gpos)
			logWarn("SYSVOL over SMB (use --sysvol with a mounted copy as a fallback)", fetchErr)
			if fetchErr == nil {
				defer cleanup()
				sysvolRoot = root
			}
		}
	}
	if sysvolRoot != "" {
		sv, svErr := collector.WalkSYSVOL(sysvolRoot, gpos)
		logWarn("SYSVOL", svErr)
		if sv != nil {
			gpos = collector.ApplyToGPOs(gpos, sv)
		}
	}
	data.GPOs = gpos

	fgpps, fgppErr := c.CollectFGPPs()
	logWarn("FGPPs", fgppErr)
	data.FGPPs = fgpps
	data.FGPPsCollected = fgppErr == nil

	gmsas, gmsaErr := c.CollectGMSAs()
	logWarn("gMSAs", gmsaErr)
	data.GMSAs = gmsas
	data.GMSAsCollected = gmsaErr == nil

	zones, dnsErr := c.CollectDNSZones()
	logWarn("DNS zones", dnsErr)
	data.DNSZones = zones

	bitlockerACLs, bitlockerErr := c.CollectBitLockerRecovery()
	logWarn("BitLocker recovery objects", bitlockerErr)
	data.BitLockerRecoveryACLs = bitlockerACLs

	dsh, dshErr := c.GetDSHeuristics()
	logWarn("dSHeuristics", dshErr)
	data.DSHeuristics = dsh
	data.DSHeuristicsCollected = dshErr == nil

	dispSpecs, dsErr := c.CollectDisplaySpecifiers()
	logWarn("display specifiers", dsErr)
	data.DisplaySpecifiers = dispSpecs

	acls, aclErr := c.CollectCriticalACLs()
	logWarn("ACLs", aclErr)
	data.ACLs = acls
	if cfg != nil && cfg.AllACLs {
		fmt.Fprintf(os.Stderr, "[*] Collecting DACLs for all users, groups and computers...\n")
		more, moreErr := c.CollectAllObjectACLs(data.ACLs)
		logWarn("all-object ACLs", moreErr)
		data.ACLs = append(data.ACLs, more...)
	}

	if cfg != nil && cfg.Profile == model.ProfileFull {
		fmt.Fprintf(os.Stderr, "[*] Running DC network probes...\n")
		data.DCs = c.RunProbes(data.DCs, *cfg)
		if len(data.CAs) > 0 {
			data.CAs = collector.RunCAProbes(data.CAs, *cfg)
		}
		if data.Domain != nil && len(data.GPOs) > 0 {
			data.Domain.WSUSTLSProbed, data.Domain.WSUSWeakTLS = collector.RunWSUSProbes(data.GPOs)
		}
	}

	if cfg != nil && cfg.SweepHosts {
		fmt.Fprintf(os.Stderr, "[*] Sweeping reachable hosts over SMB for sessions & local admin groups...\n")
		var sw collector.SweepStats
		data.Computers, data.DCs, sw = collector.SweepHosts(data.Computers, data.DCs, *cfg)
		fmt.Fprintf(os.Stderr, "[+] Host sweep: %d/%d reachable (%d sessions, %d local-group memberships)\n",
			sw.Reachable, sw.Attempted, sw.Sessions, sw.LocalGroups)
	}

	fmt.Fprintf(os.Stderr, "[+] Collected: %d users, %d computers, %d groups, %d GPOs, %d CAs\n",
		len(data.Accounts), len(data.Computers), len(data.Groups), len(data.GPOs), len(data.CAs))

	return data, nil
}
