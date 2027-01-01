// Go refuses to read a certificate with a negative serial number. Samba's default certificate and
// some old CAs have one, and a scan could then not connect at all. Verification is unaffected.
//
//go:debug x509negativeserial=1
package main

import (
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/Adarsh-S-R/KeylineAD/internal/acl"
	"github.com/Adarsh-S-R/KeylineAD/internal/adcs"
	"github.com/Adarsh-S-R/KeylineAD/internal/adexplorer"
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
	"github.com/Adarsh-S-R/KeylineAD/internal/telemetry"
	"github.com/Adarsh-S-R/KeylineAD/internal/term"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

var version = "dev"

// buildVersion is the version set by the release build. "go install ...@v1.2.3" does not set it,
// but records the module version in the program.
func buildVersion() string {
	if version == "dev" {
		if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
			return bi.Main.Version
		}
	}
	return version
}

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
	version = buildVersion()
	if err := rootCmd().Execute(); err != nil {
		os.Exit(1)
	}
}

// bannerCommands show the logo: the ones a person starts and then watches.
var bannerCommands = map[string]bool{"kad": true, "kad scan": true, "kad snapshot": true, "kad ui": true}

func rootCmd() *cobra.Command {
	var aiBrief bool
	var company, client, logo string
	var noBanner bool
	var logPath string
	root := &cobra.Command{
		Use:     "kad",
		Version: version,
		Short:   "KeylineAD (kad) - Active Directory posture & attack-graph workbench",
		Long:    "KeylineAD (kad): open-source Active Directory security audit, BloodHound CE export, SQLite store, and local web UI.",
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			if aiBrief {
				_ = os.Setenv("KEYLINEAD_AI_REPORT", "1")
			}
			cmd.SilenceUsage = true
			if err := output.SetBranding(company, client, logo); err != nil {
				return err
			}
			if logPath != "" {
				if err := checkLog(cmd, args, logPath); err != nil {
					return err
				}
			}
			if err := checkOutputs(cmd, args); err != nil {
				return err
			}
			if logPath != "" {
				f, err := output.CreatePrivate(logPath)
				if err != nil {
					return fmt.Errorf("--log: %w", err)
				}
				term.LogTo(f) // open until kad exits
			}
			if !noBanner && bannerCommands[cmd.CommandPath()] {
				term.Banner(version)
			}
			return nil
		},
		Run: func(cmd *cobra.Command, args []string) { _ = cmd.Help() },
	}
	root.SetErrPrefix(term.ErrorPrefix())
	root.SetErr(term.ErrorWriter{})
	root.PersistentFlags().StringVar(&logPath, "log", "", "Also write the messages to this file, without color (use this instead of | tee)")
	root.PersistentFlags().BoolVar(&noBanner, "no-banner", false, "Do not print the logo (NO_COLOR=1 turns color off)")
	root.PersistentFlags().BoolVar(&aiBrief, "ai-brief", false, "Add an AI-written executive brief to HTML/PDF reports (sends the domain name, score and built-in rule names to Google Gemini; needs GEMINI_API_KEY; never sends custom findings or directory data)")
	root.PersistentFlags().StringVar(&company, "company", "", "Your company name, shown on HTML and PDF reports")
	root.PersistentFlags().StringVar(&client, "client", "", "Client name, shown on HTML and PDF reports")
	root.PersistentFlags().StringVar(&logo, "logo", "", "PNG or JPEG logo (up to 2 MB) for HTML and PDF reports, instead of the KeylineAD logo")
	root.AddCommand(scanCmd())
	root.AddCommand(analyzeCmd())
	root.AddCommand(importCmd())
	root.AddCommand(snapshotCmd())
	root.AddCommand(uiCmd())
	root.AddCommand(scansCmd())
	root.AddCommand(reportCmd())
	root.AddCommand(kerberoastCmd())
	// cobra adds this command itself, and shows its help for a mistyped shell name as if nothing
	// was wrong.
	root.InitDefaultCompletionCmd()
	if c, _, err := root.Find([]string{"completion"}); err == nil {
		c.RunE = func(cmd *cobra.Command, args []string) error { return cmd.Help() }
	}
	return root
}

// checkLog refuses a --log file the command also reads or writes, such as the scan database,
// because creating the log would empty it.
func checkLog(cmd *cobra.Command, args []string, path string) error {
	used := append([]string{}, args...)
	cmd.Flags().VisitAll(func(f *pflag.Flag) {
		if f.Name == "log" {
			return
		}
		if list, ok := f.Value.(pflag.SliceValue); ok {
			used = append(used, list.GetSlice()...)
			return
		}
		used = append(used, f.Value.String())
	})
	if f := cmd.Flags().Lookup("format"); f != nil { // the names used when -o is not given
		used = append(used, defaultOutput(f.Value.String()), analysisOutput(f.Value.String()))
	}
	for _, u := range used {
		if u != "" && sameFile(u, path) {
			return fmt.Errorf("--log: %s is already used by this command; choose another file", path)
		}
	}
	if isDatabase(path) {
		return fmt.Errorf("--log: %s is a database; choose another file", path)
	}
	return nil
}

func scanCmd() *cobra.Command {
	cfg := &model.ScanConfig{}
	var evtxPaths, dmzSites []string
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
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.SilenceUsage = true
			cfg.PasswordSet = cmd.Flags().Changed("password")
			switch profile {
			case "passive":
				cfg.Profile = model.ProfilePassive
			case "full":
				cfg.Profile = model.ProfileFull
			case "standard":
				cfg.Profile = model.ProfileStandard
			default:
				return fmt.Errorf("unknown --profile %q: use passive, standard or full", profile)
			}
			if err := checkFormat(format, "html", "pdf", "json", "bloodhound", "bh", "sqlite", "none"); err != nil {
				return err
			}
			cfg.TLSVerify = tlsVerify
			// Look at the --evtx paths now: a typo should fail before the live collection, not after.
			if err := telemetry.Check(evtxPaths); err != nil {
				return fmt.Errorf("--evtx: %w", err)
			}
			if err := checkDestinations(cmd, args); err != nil {
				return err
			}

			term.Printf("[*] Connecting to %s...\n", cfg.Domain)
			client, err := collector.Connect(cfg)
			if err != nil {
				return fmt.Errorf("connect: %w", err)
			}
			defer client.Close()
			if cfg.BoundAs != "" {
				term.Printf("[+] Certificate accepted: logged on as %s\n", cfg.BoundAs)
			}

			term.Printf("[*] Collecting domain data (profile=%s)...\n", profile)
			data, err := collect(client, cfg)
			if err != nil {
				return fmt.Errorf("collect: %w", err)
			}
			if err := checkRead(cfg, data); err != nil {
				return err
			}

			if err := attachEvtx(data, evtxPaths); err != nil {
				return err
			}
			data.DMZSites = dmzSites
			acl.ResolveScanPrincipals(data)

			term.Printf("[*] Running %d checks...\n", len(checks.Registry))
			results := checks.RunAll(data)
			summary := scoring.Summarize(results)

			fqdn := cfg.Domain
			if data.Domain != nil && data.Domain.FQDN != "" {
				fqdn = data.Domain.FQDN
			}
			sr := &model.ScanResult{
				ScanID:    newScanID("KL"),
				ScannedAt: time.Now().UTC(),
				Domain:    fqdn,
				Summary:   summary,
				Checks:    results,
				ScanData:  data,
			}

			g := graph.Build(data)
			scoring.Apply(sr, g)
			printSummary(sr, g)

			return saveAndExport(sr, g, dbPath, profile, "cli", exportPath(cmd, args), format)
		},
	}

	cmd.Flags().StringVarP(&cfg.Domain, "domain", "d", "", "Target domain FQDN (required)")
	cmd.Flags().StringVarP(&cfg.Server, "server", "s", "", "DC IP or FQDN")
	cmd.Flags().StringVarP(&cfg.Username, "username", "u", "", "Username")
	cmd.Flags().StringVarP(&cfg.Password, "password", "p", "", "Password")
	cmd.Flags().StringVar(&cfg.NTHash, "nthash", "", "NT hash for pass-the-hash")
	cmd.Flags().StringVar(&cfg.CCachePath, "ccache", "", "Kerberos .ccache path")
	cmd.Flags().StringVar(&cfg.CertPath, "cert", "", "PEM client certificate for LDAPS certificate logon (LDAP only: add --sysvol for GPO files)")
	cmd.Flags().StringVar(&cfg.KeyPath, "key", "", "PEM private key for --cert (omit when the --cert file holds both)")
	cmd.Flags().StringVar(&cfg.PFXPath, "pfx", "", "PKCS#12 (.pfx/.p12) client certificate, instead of --cert/--key")
	cmd.Flags().StringVar(&cfg.PFXPassword, "pfx-pass", "", "Password of the --pfx file")
	cmd.Flags().StringVarP(&outFile, "output", "o", "report.html", "Output file")
	cmd.Flags().StringVarP(&format, "format", "f", "html", "Output format: html|pdf|json|bloodhound|sqlite")
	cmd.Flags().StringVar(&profile, "profile", "standard", "Scan profile: passive|standard|full (full adds DC wire probes. Its LDAP signing probe sends nothing unless --insecure-ldap is set; then it sends the scan account's NTLM authentication unsigned over LDAP:389 to every DC, see --insecure-ldap. Without the flag LDAP signing is read from each DC's registry or its GPOs)")
	cmd.Flags().StringVar(&dbPath, "db", defaultDB(), "SQLite database path (empty to disable)")
	cmd.Flags().StringVar(&cfg.SysvolPath, "sysvol", "", "Local path to a copy/mount of SYSVOL\\<domain> (enables GPP cpassword, GptTmpl.inf, registry.pol checks)")
	cmd.Flags().BoolVar(&cfg.AllACLs, "all-acls", false, "Collect DACLs for every user, group and computer (larger scan; enables multi-hop ACL attack paths)")
	cmd.Flags().BoolVar(&cfg.SweepHosts, "sweep-hosts", false, "Sweep reachable computers over SMB (445/tcp) for active sessions, local Admin/RDP/WinRM/DCOM groups, and cleartext AutoLogon registry credentials; also probes VNC (5900/tcp), SNMP default community (161/udp), FTP anonymous login (21/tcp), Telnet (23/tcp), outdated/weak SSH banners (22/tcp), and unauthenticated Redis (6379/tcp) / MongoDB (27017/tcp) reachability - these unauthenticated protocol probes run even with no domain credential supplied")
	cmd.Flags().BoolVar(&cfg.SearchShares, "search-shares", false, "Read small text files on the shares of reachable DCs and computers and report passwords in them (opens other people's files: get approval first; passwords are stored masked and never tried)")
	cmd.Flags().BoolVar(&cfg.RevealSecrets, "reveal-secrets", false, "Store the real plaintext AutoLogon password found by --sweep-hosts in the scan data/exports instead of a redacted placeholder (handle the resulting .db/.json/.html/.pdf as highly sensitive)")
	cmd.Flags().BoolVar(&tlsVerify, "tls-verify", true, "Verify the DC's TLS certificate on LDAPS (disable only against a lab DC with a self-signed/untrusted cert)")
	cmd.Flags().StringSliceVar(&evtxPaths, "evtx", nil, evtxFlagHelp)
	cmd.Flags().StringSliceVar(&dmzSites, "dmz-sites", nil, "AD sites that are a DMZ, comma separated: a writable DC in one of them is reported")
	cmd.Flags().BoolVar(&cfg.InsecureLDAP, "insecure-ldap", false, "Allow a password, --nthash or --ccache bind to fall back to plaintext LDAP:389 when LDAPS:636 is unreachable, and let --profile full's LDAP signing probe send the scan account's NTLM authentication (password or --nthash scans) unsigned over LDAP:389 to every DC, plus a simple bind with the password in clear to a DC that refuses NTLM. Anyone on the network path can relay or crack that authentication. Without this flag nothing is sent over 389 with a credential: the scan fails instead of falling back, and the signing probe is skipped (LDAP signing then comes from each DC's registry or GPOs)")
	_ = cmd.MarkFlagRequired("domain")
	return cmd
}

// reportFormats are the export formats analyze, snapshot and scans export accept.
var reportFormats = []string{"html", "pdf", "json", "bloodhound", "bh"}

// checkFormat rejects a mistyped --format before any work is done, instead of silently writing HTML.
func checkFormat(format string, allowed ...string) error {
	if slices.Contains(allowed, strings.ToLower(format)) {
		return nil
	}
	return fmt.Errorf("unknown --format %q: use %s", format, strings.Join(allowed, ", "))
}

func analyzeCmd() *cobra.Command {
	var evtxPaths []string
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
			if err := checkFormat(format, reportFormats...); err != nil {
				return err
			}
			if err := checkDestinations(cmd, args); err != nil {
				return err
			}
			b, err := os.ReadFile(args[0])
			if err != nil {
				return err
			}
			// Accept both shapes: a raw ScanData document, and a full ScanResult - what
			// `kad scan -f json`/`kad analyze -f json` actually write (their "ScanData" field
			// export name notwithstanding) - by unwrapping its nested ScanData field.
			data, err := parseScanInput(b)
			if err != nil {
				return err
			}
			if err := attachEvtx(&data, evtxPaths); err != nil {
				return err
			}
			return analyzeScanData(&data, dbPath, exportPath(cmd, args), format, "analyzed", "cli-analyze")
		},
	}
	cmd.Flags().StringVar(&dbPath, "db", defaultDB(), "SQLite database path (empty to skip storing; the export is then always written)")
	cmd.Flags().StringVarP(&outFile, "output", "o", "", "Export path (default report.html, report.pdf, analysis.json or bloodhound.zip when -f is given)")
	cmd.Flags().StringVarP(&format, "format", "f", "html", "Optional export format: html|pdf|json|bloodhound")
	cmd.Flags().StringSliceVar(&evtxPaths, "evtx", nil, evtxFlagHelp)
	return cmd
}

// parseScanInput reads a ScanData document or a ScanResult wrapping one. A wrapper whose
// ScanData does not parse is an error (it used to fall through and be saved as an empty scan),
// and so is JSON with none of the fields a collector always writes, such as a BloodHound file.
func parseScanInput(b []byte) (model.ScanData, error) {
	var data model.ScanData
	var wrapped struct {
		ScanData json.RawMessage
	}
	if json.Unmarshal(b, &wrapped) == nil && len(wrapped.ScanData) > 0 && strings.TrimSpace(string(wrapped.ScanData)) != "null" {
		if err := json.Unmarshal(wrapped.ScanData, &data); err != nil {
			return data, fmt.Errorf("parse the ScanData of this ScanResult: %w", err)
		}
	} else if err := json.Unmarshal(b, &data); err != nil {
		return data, fmt.Errorf("parse ScanData/ScanResult JSON: %w", err)
	}
	if data.Domain == nil && len(data.Accounts) == 0 && len(data.Computers) == 0 && len(data.Groups) == 0 && len(data.DCs) == 0 {
		return data, fmt.Errorf("the file has no ScanData fields (Domain, Accounts, Computers, Groups, DCs); use kad import for BloodHound data or kad snapshot for an AD Explorer snapshot")
	}
	return data, nil
}

// defaultOutput is the file an export goes to when no name is given.
func defaultOutput(format string) string {
	switch strings.ToLower(format) {
	case "json":
		return "scan.json"
	case "pdf":
		return "report.pdf"
	case "bloodhound", "bh":
		return "bloodhound.zip"
	}
	return "report.html"
}

// analysisOutput is defaultOutput for a command that reads a saved scan, which is often called
// scan.json itself.
func analysisOutput(format string) string {
	if strings.EqualFold(format, "json") {
		return "analysis.json"
	}
	return defaultOutput(format)
}

// analyzeScanData runs rules, scoring and the graph on data, prints the summary, stores the
// scan when dbPath is set and writes the export when outFile is.
func analyzeScanData(data *model.ScanData, dbPath, outFile, format, source, origin string) error {
	acl.ResolveScanPrincipals(data)
	results := checks.RunAll(data)
	summary := scoring.Summarize(results)

	dom := "unknown.local"
	if data.Domain != nil && data.Domain.FQDN != "" {
		dom = data.Domain.FQDN
	}
	sr := &model.ScanResult{
		ScanID:    newScanID("KL"),
		ScannedAt: time.Now().UTC(),
		Domain:    dom,
		Summary:   summary,
		Checks:    results,
		ScanData:  data,
	}
	g := graph.Build(data)
	scoring.Apply(sr, g)
	printSummary(sr, g)

	return saveAndExport(sr, g, dbPath, source, origin, outFile, format)
}

// saveAndExport stores the scan when dbPath is set and writes the export when outFile is. A scan
// that cannot be saved is still exported, and the command fails.
func saveAndExport(sr *model.ScanResult, g *graph.Graph, dbPath, source, origin, outFile, format string) error {
	var saveErr error
	if dbPath != "" {
		if saveErr = saveScan(sr, g, dbPath, source, origin); saveErr == nil {
			term.Printf("[+] Scan %s saved to %s\n", sr.ScanID, absPath(dbPath))
			defer printNext(dbPath)
		}
	}
	if saveErr != nil && outFile == "" && origin == "cli" {
		// A live scan without an export: nothing else holds what it collected.
		outFile, format = rescueFile(sr.ScanID), "json"
	}
	var exportErr error
	switch f := strings.ToLower(format); {
	case outFile == "":
	case f == "bloodhound" || f == "bh":
		exportErr = output.WriteBloodHound(sr.ScanData, outFile)
	case f == "pdf":
		exportErr = output.WritePDF(sr, sr.ScanData, g, outFile)
	case f == "json":
		exportErr = output.WriteJSON(sr, outFile)
	default:
		exportErr = output.WriteHTML(sr, sr.ScanData, g, outFile)
	}
	if saveErr != nil {
		return notSaved(dbPath, saveErr, outFile, exportErr)
	}
	return exportErr
}

// rescueFile is where a scan that could not be saved goes: the current folder, or the folder for
// temporary files when that takes no file either. kad analyze reads it.
func rescueFile(scanID string) string {
	name := scanID + ".json"
	if output.CheckWritable(name) != nil {
		return filepath.Join(os.TempDir(), name)
	}
	return name
}

func saveScan(sr *model.ScanResult, g *graph.Graph, dbPath, source, origin string) error {
	st, err := store.Open(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()
	return st.SaveScan(sr, g, source, origin)
}

// sysvolSkipNote says why a scan with this configuration does not read SYSVOL over SMB, "" when it
// does or was given a copy with --sysvol.
func sysvolSkipNote(cfg *model.ScanConfig) string {
	switch {
	case cfg == nil || cfg.SysvolPath != "":
	case cfg.Profile == model.ProfilePassive:
		return "SYSVOL was not read (passive profile without --sysvol)."
	case cfg.BoundAs != "":
		return "SYSVOL was not read (a certificate logon covers LDAP only; use --sysvol)."
	case cfg.CCachePath != "":
		return "SYSVOL was not read (a --ccache logon covers LDAP only; mount SYSVOL with the ticket and use --sysvol), so GPO file settings and GPP passwords were not checked."
	case cfg.Username == "":
		return "SYSVOL was not read (it needs a logon, or a copy given with --sysvol), so GPO file settings and GPP passwords were not checked."
	}
	return ""
}

// sysvolCapNote says how many files the SYSVOL copy left out at its size limit ("" for none).
func sysvolCapNote(sv *collector.SysvolCopy) string {
	if sv == nil || sv.CapSkipped == 0 {
		return ""
	}
	note := fmt.Sprintf("SYSVOL copy reached its 256 MB limit: %d file(s) were not fetched", sv.CapSkipped)
	if sv.PolicyCapSkipped > 0 {
		note += fmt.Sprintf(", %d of them GPO policy files, so GPO file settings and GPP passwords may be incomplete", sv.PolicyCapSkipped)
	} else {
		note += " (scripts only; every GPO policy file was read), so script password findings may be incomplete"
	}
	return note + "; mount SYSVOL and use --sysvol to read all of it."
}

// sysvolUnreadNote says how many SYSVOL files and folders exist but could not be read ("" for
// none), and names the first.
func sysvolUnreadNote(g *collector.SysvolGaps) string {
	if g.Unread == 0 {
		return ""
	}
	if g.Lost {
		return fmt.Sprintf("SYSVOL: the connection broke at %s. What came after it was not read, and rules that depend on it and found nothing in the rest were not evaluated.", g.First)
	}
	return fmt.Sprintf("SYSVOL: %d file(s) or folder(s) could not be read, first %s. Rules that depend on them and found nothing in the rest were not evaluated.", g.Unread, g.First)
}

// sysvolLimitNote says which scripts were left out because of a limit on their number ("" for none).
func sysvolLimitNote(g *collector.SysvolGaps) string {
	if g.Beyond == "" {
		return ""
	}
	return fmt.Sprintf("SYSVOL: not every script was read, first left out %s. Script password rules that found nothing in the rest were not evaluated.", g.Beyond)
}

// markSysvolCut records which kinds of files are missing from the read of SYSVOL, so the rules
// that need them do not take what was read for all there is.
func markSysvolCut(data *model.ScanData, cov *model.Coverage, g *collector.SysvolGaps) {
	cov.SysvolPolicyCut, cov.SysvolCutGPOs = g.Policy, g.GPOs
	cov.SysvolScriptCut = g.Scripts
	cov.SysvolListingCut = g.Listing
	if g.Netlogon {
		data.NetlogonScanned = false
		cov.NetlogonCut = true
	}
}

const evtxFlagHelp = "Exported DC event logs (.evtx files or folders, searched recursively; repeatable) for the NTLMv1, LDAP binding and Kerberos RC4 rules; read locally"

// attachEvtx reads event logs into data.Events (no-op without paths).
func attachEvtx(data *model.ScanData, paths []string) error {
	if len(paths) == 0 {
		return nil
	}
	t, err := telemetry.Load(paths)
	if err != nil {
		return fmt.Errorf("--evtx: %w", err)
	}
	data.Events = t
	term.Printf("[+] Read %d event(s) from %d log file(s)\n", t.Events, t.Files)
	if t.SkippedRecords > 0 {
		term.Printf("[!] --evtx: %d event record(s) could not be decoded and were skipped\n", t.SkippedRecords)
		if data.Coverage != nil {
			data.Coverage.Notes = append(data.Coverage.Notes, fmt.Sprintf(
				"Event logs: %d event record(s) could not be decoded and were skipped; what they say is not in the event log rules.", t.SkippedRecords))
		}
	}
	if len(t.SkippedFiles) > 0 {
		for _, f := range t.SkippedFiles {
			term.Printf("[!] --evtx: skipped %s\n", listCell(f))
		}
		if data.Coverage != nil {
			data.Coverage.Notes = append(data.Coverage.Notes, fmt.Sprintf(
				"Event logs: %d .evtx file(s) could not be read and were skipped: %s.",
				len(t.SkippedFiles), strings.Join(t.SkippedFiles, "; ")))
		}
	}
	return nil
}

func snapshotCmd() *cobra.Command {
	var dbPath, outFile, format, sysvol, saveData string
	var evtxPaths []string
	cmd := &cobra.Command{
		Use:   "snapshot [adexplorer.dat]",
		Short: "Audit an offline Sysinternals AD Explorer snapshot (no network access)",
		Long: "Reads an AD Explorer snapshot (.dat) and runs every LDAP collector against it offline, " +
			"then evaluates rules and the attack graph like a scan. Nothing is sent over the network. " +
			"Constructed attributes (replication metadata) and wire probes are not in snapshots, so those " +
			"rules report NotEvaluable. Add --sysvol with a copy of SYSVOL for GPO file checks.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.SilenceUsage = true
			if err := checkFormat(format, reportFormats...); err != nil {
				return err
			}
			if err := checkDestinations(cmd, args); err != nil {
				return err
			}
			snap, err := adexplorer.ReadFile(args[0])
			if err != nil {
				return err
			}
			term.Printf("[*] Snapshot of %s taken %s: %d objects, %d attribute definitions\n",
				listCell(snap.Header.Server), snap.Header.Taken.Format(time.RFC3339), len(snap.Entries), len(snap.Properties))
			c, err := collector.NewSnapshotClient(snap)
			if err != nil {
				return err
			}
			cfg := &model.ScanConfig{Domain: c.DomainFQDN(), Profile: model.ProfilePassive, SysvolPath: sysvol}
			data, err := collect(c, cfg)
			if err != nil {
				return err
			}
			if !snap.Header.Taken.IsZero() {
				data.RunDate = snap.Header.Taken
			}
			if data.Coverage != nil {
				data.Coverage.Source = "adexplorer"
				data.Coverage.Notes = append(data.Coverage.Notes, "Data comes from an AD Explorer snapshot: replication metadata, DC/CA wire probes and host sweeps are not available.")
			}
			if saveData != "" {
				b, err := json.MarshalIndent(data, "", "  ")
				if err != nil {
					return err
				}
				if err := output.WriteFile(saveData, func(w io.Writer) error { _, err := w.Write(b); return err }); err != nil {
					return err
				}
				term.Printf("[+] ScanData written to %s\n", saveData)
			}
			if err := attachEvtx(data, evtxPaths); err != nil {
				return err
			}
			return analyzeScanData(data, dbPath, exportPath(cmd, args), format, "adexplorer", "cli-snapshot")
		},
	}
	cmd.Flags().StringVar(&dbPath, "db", defaultDB(), "SQLite database path (empty to skip storing; the export is then always written)")
	cmd.Flags().StringVarP(&outFile, "output", "o", "", "Export path (default report.html, report.pdf, analysis.json or bloodhound.zip when -f is given)")
	cmd.Flags().StringVarP(&format, "format", "f", "html", "Optional export format: html|pdf|json|bloodhound")
	cmd.Flags().StringVar(&sysvol, "sysvol", "", "Local copy of SYSVOL\\<domain> for GPO file checks")
	cmd.Flags().StringSliceVar(&evtxPaths, "evtx", nil, evtxFlagHelp)
	cmd.Flags().StringVar(&saveData, "save-scandata", "", "Also write the collected ScanData JSON here (for kad analyze)")
	return cmd
}

func importCmd() *cobra.Command {
	var (
		dbPath       string
		allowPartial bool
	)
	cmd := &cobra.Command{
		Use:   "import [sharphound.zip|bloodhound.json]",
		Short: "Import a SharpHound / BloodHound CE archive into SQLite for Cypher & graph analysis",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.SilenceUsage = true
			if err := checkDestinations(cmd, args); err != nil {
				return err
			}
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
				data, err = input.ImportBloodHoundZipWith(f, info.Size(), input.ImportOptions{AllowPartial: allowPartial})
			} else {
				raw, readErr := os.ReadFile(args[0])
				if readErr != nil {
					return readErr
				}
				data, err = input.ImportBloodHoundJSONWith(raw, input.ImportOptions{AllowPartial: allowPartial})
			}
			if err != nil {
				return err
			}
			if data.Coverage != nil {
				for _, w := range data.Coverage.ImportWarnings {
					term.Println("[!] " + listCell(w)) // names from the file
				}
			}

			results := checks.RunAll(data)
			summary := scoring.Summarize(results)
			dom := "bh-import.local"
			if data.Domain != nil && data.Domain.FQDN != "" {
				dom = data.Domain.FQDN
			}
			sr := &model.ScanResult{
				ScanID:    newScanID("BH"),
				ScannedAt: time.Now().UTC(),
				Domain:    dom,
				Summary:   summary,
				Checks:    results,
				ScanData:  data,
			}
			g := graph.Build(data)
			scoring.Apply(sr, g)
			st, err := store.Open(dbPath)
			if err != nil {
				return err
			}
			defer st.Close()
			if err := st.SaveScan(sr, g, "bloodhound", "cli-import"); err != nil {
				return err
			}
			term.Printf("[+] Imported %s\n", args[0])
			printSummary(sr, g)
			term.Printf("[+] Scan %s saved to %s\n", sr.ScanID, absPath(dbPath))
			printNext(dbPath)
			return nil
		},
	}
	cmd.Flags().StringVar(&dbPath, "db", defaultDB(), "SQLite database path")
	cmd.Flags().BoolVar(&allowPartial, "allow-partial", false, "Import what parsed when a JSON file is cut off or corrupted, instead of stopping (the broken file is named in the scan's notes)")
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
		Args:  noArgs,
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

			term.Printf("[+] KeylineAD UI + API listening on http://%s (db=%s)\n", listen, dbPath)
			term.Printf("[*] Over SSH jumpbox, forward locally: ssh -L 8080:%s <user>@<jumpbox>\n", listen)
			if hosts := srv.AllowedHosts(); len(hosts) > 0 {
				term.Printf("[*] Accepting Host headers: loopback, %s\n", strings.Join(hosts, ", "))
			}
			return httpSrv.ListenAndServe()
		},
	}
	cmd.Flags().StringVar(&dbPath, "db", defaultDB(), "SQLite database path")
	cmd.Flags().StringVar(&listen, "listen", "127.0.0.1:8080", "HTTP listen address")
	return cmd
}

func scansCmd() *cobra.Command {
	var dbPath string
	cmd := &cobra.Command{
		Use:   "scans",
		Short: "Manage, diff, and export stored SQLite scans",
		Args:  cobra.NoArgs, // a mistyped subcommand
		RunE:  func(cmd *cobra.Command, args []string) error { return cmd.Help() },
	}
	cmd.PersistentFlags().StringVar(&dbPath, "db", defaultDB(), "SQLite database path")

	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List stored scans",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.SilenceUsage = true
			st, err := openStored(dbPath)
			if errors.Is(err, os.ErrNotExist) {
				fmt.Printf("No scans stored: %s does not exist.\n", listCell(absPath(dbPath)))
				return nil
			}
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
				// The domain comes from imported data: an escape sequence or a line break in it
				// could redraw the terminal or forge a line of this list.
				fmt.Printf("%-20s  %-22s  Score:%s  Vuln:%3d  Paths:%3d  %s\n",
					listCell(m.ScanID), listCell(m.Domain), score, m.Summary.Vulnerable, m.PathCount, m.ScannedAt.Format("2006-01-02 15:04"))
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
			st, err := openStored(dbPath)
			if err != nil {
				return err
			}
			defer st.Close()
			// Scores the baseline the way the newer scan was scored, so a scan stored by an older
			// version does not show the new formula as drift.
			d, err := api.DiffScans(st, args[0], args[1])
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
			st, err := openStored(dbPath)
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
			if err := checkFormat(expFmt, reportFormats...); err != nil {
				return err
			}
			st, err := openStored(dbPath)
			if err != nil {
				return err
			}
			defer st.Close()
			sr, g, _, err := st.GetScan(args[0])
			if err != nil {
				return err
			}
			expOut = exportPath(cmd, args)
			switch strings.ToLower(expFmt) {
			case "bloodhound", "bh":
				return output.WriteBloodHound(sr.ScanData, expOut)
			case "json":
				return output.WriteJSON(sr, expOut)
			case "pdf":
				return output.WritePDF(sr, sr.ScanData, g, expOut)
			default:
				return output.WriteHTML(sr, sr.ScanData, g, expOut)
			}
		},
	}
	exportCmd.Flags().StringVarP(&expFmt, "format", "f", "bloodhound", "Export format: bloodhound|html|pdf|json")
	exportCmd.Flags().StringVarP(&expOut, "output", "o", "", "Output file path")

	cmd.AddCommand(listCmd, diffCmd, simCmd, exportCmd)
	return cmd
}

// openStored opens the database a command reads scans from. store.Open would make a missing one,
// and leave an empty file behind for a mistyped path.
func openStored(dbPath string) (*store.Store, error) {
	if !strings.HasPrefix(dbPath, "file:") {
		if _, err := os.Stat(cmp.Or(dbPath, "keylinead.db")); err != nil {
			return nil, fmt.Errorf("%w (set --db or KAD_DB to the database that holds the scans)", err)
		}
	}
	return store.Open(dbPath)
}

// noArgs refuses arguments a command would ignore. A switch with a space before its value, such as
// --tls-verify false, leaves the value as an argument and stays on.
func noArgs(cmd *cobra.Command, args []string) error {
	if len(args) == 0 {
		return nil
	}
	cmd.SilenceUsage = true
	hint := ""
	if a := strings.ToLower(args[0]); a == "true" || a == "false" {
		hint = fmt.Sprintf("; write a switch as --name=%s", a)
	}
	return fmt.Errorf("%s takes no argument, but was given %q%s", cmd.CommandPath(), args[0], hint)
}

// listCell is term.Clean for one cell of a one-line-per-item list: line breaks and tabs become
// "?" and " " too.
func listCell(s string) string {
	return strings.NewReplacer("\n", "?", "\t", " ").Replace(term.Clean(s))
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

// collect runs all LDAP collectors (plus probes on full profile) and returns ScanData.
// ScanData.Coverage records which steps ran and succeeded, so checks can tell "not collected"
// from "collected, nothing found"; failed optional steps are listed in plain words in Notes.
func collect(c *collector.Client, cfg *model.ScanConfig) (*model.ScanData, error) {
	cov := &model.Coverage{Source: "ldap"}
	data := &model.ScanData{RunDate: time.Now().UTC(), Version: version, Coverage: cov}
	logWarn := func(label string, err error) {
		if err != nil {
			term.Printf("[!] %s: %v\n", label, err)
		}
	}
	// failed logs a failed optional step and records it for the report's scope section.
	failed := func(label, note string, err error) {
		if err == nil {
			return
		}
		logWarn(label, err)
		cov.Notes = append(cov.Notes, note)
	}

	var err error
	di, err := c.CollectDomainInfo()
	if err != nil {
		return nil, fmt.Errorf("domain info: %w", err)
	}
	data.Domain = di
	if given := cfg; given != nil {
		cfg = collector.ScannedDomain(given, di.FQDN)
		if !strings.EqualFold(cfg.Domain, strings.TrimSuffix(given.Domain, ".")) {
			note := fmt.Sprintf("The domain controller serves %s, not %s as given with --domain; %s was scanned.", di.FQDN, given.Domain, di.FQDN)
			term.Printf("[!] %s\n", note)
			cov.Notes = append(cov.Notes, note)
		}
	}
	if pp, lp, ppErr := c.CollectPasswordPolicy(); ppErr != nil {
		failed("domain password policy", "The domain password and lockout policy could not be read.", ppErr)
	} else {
		di.PasswordPolicy, di.LockoutPolicy = pp, lp
	}
	if !di.Pre2kCollected {
		cov.Notes = append(cov.Notes, "The Pre-Windows 2000 Compatible Access group could not be read.")
	}

	c.CollectForestSettings(di)
	schemaNames, schemaErr := c.CollectSchemaAttributeNames()
	logWarn("LAPS schema attributes", schemaErr)
	data.SchemaAttributeNames = schemaNames
	if data.DCs, err = c.CollectDomainControllers(); err != nil {
		return nil, fmt.Errorf("DCs: %w", err)
	}
	if data.Accounts, err = c.CollectAccounts(); err != nil {
		return nil, fmt.Errorf("accounts: %w", err)
	}
	// lastLogonTimestamp, pwdLastSet and whenCreated are read with every account and computer.
	cov.LogonTimestamps = true
	cov.LogonScripts = true // scriptPath is read with every account
	if cfg != nil {
		cov.ScanAccount = collector.FDScanAccount(cfg.Username)
		if cfg.BoundAs != "" {
			cov.ScanAccount = collector.FDScanAccount(cfg.BoundAs)
		}
	}
	if data.Computers, err = c.CollectComputers(); err != nil {
		return nil, fmt.Errorf("computers: %w", err)
	}
	groups, grpErr := c.CollectGroups()
	switch {
	case grpErr == nil:
		cov.GroupMembers = true
	case errors.Is(grpErr, collector.ErrGroupMembersIncomplete):
		failed("group members", "Some large groups' member lists could not be read in full; their membership may be incomplete.", grpErr)
	default:
		return nil, fmt.Errorf("groups: %w", grpErr)
	}
	data.Groups = groups

	ous, ouErr := c.CollectOUs()
	failed("OUs", "Organizational units could not be read; OU delegation and deletion-protection checks were not evaluated.", ouErr)
	data.OUs = ous
	cov.OUs = ouErr == nil

	domLinks, siteLinks, linkErr := c.CollectGPLinkScope()
	failed("GPO link scope (domain/site gPLink)", "GPO links on the domain root and sites could not be read; GPO scope is approximate.", linkErr)
	data.DomainGPLinks, data.SiteGPLinks = domLinks, siteLinks
	data.GPLinkScopeCollected = linkErr == nil && ouErr == nil

	adSites, siteErr := c.CollectADSites()
	failed("AD sites", "AD site permissions could not be read; GPO-link rights on sites were not evaluated.", siteErr)
	data.ADSites, data.ADSitesCollected = adSites, siteErr == nil

	trusts, trustErr := c.CollectTrusts()
	failed("trusts", "Domain trusts could not be read; trust checks were not evaluated.", trustErr)
	data.Trusts = trusts
	cov.Trusts = trustErr == nil

	cas, templates, oidLinks, pubTpls, adcsErr := c.CollectADCS()
	logWarn("ADCS (no CA?)", adcsErr)
	data.CAs, data.CertTemplates, data.OIDLinksCollected, data.PublishedTemplatesCollected = cas, templates, oidLinks, pubTpls
	if adcsErr == nil {
		// Templates were read; their ACLs count as collected when at least one DACL came back
		// (or there are no templates at all).
		cov.TemplateACLs = len(templates) == 0 || colAnyTemplateACL(templates)
		if !cov.TemplateACLs {
			cov.Notes = append(cov.Notes, "Certificate template permissions could not be read; template enrollment checks were not evaluated.")
		}
	} else if len(cas) > 0 {
		cov.Notes = append(cov.Notes, "Certificate templates could not be read; ADCS template checks were not evaluated.")
	}
	if len(cas) > 0 {
		ntauth, ntErr := c.CollectNTAuth()
		failed("NTAuth store", "The NTAuth certificate store could not be read.", ntErr)
		data.NTAuthThumbprints, data.NTAuthCollected = ntauth, ntErr == nil
	}

	gpos, gpoErr := c.CollectGPOs()
	failed("GPOs", "Group Policy objects could not be read.", gpoErr)
	sysvolRoot, sysvolShown := "", ""
	var svCopy *collector.SysvolCopy
	if cfg != nil {
		if cfg.SysvolPath != "" {
			root, rootErr := collector.ResolveSysvolRoot(cfg.SysvolPath, di.FQDN)
			failed("--sysvol", "The --sysvol path does not hold a SYSVOL Policies folder; GPO file settings were not read.", rootErr)
			sysvolRoot = root
		} else if sysvolSkipNote(cfg) == "" && len(gpos) > 0 {
			host := cfg.Server
			if host == "" {
				host = cfg.Domain
			}
			term.Printf("[*] Fetching SYSVOL policy files over SMB from %s...\n", host)
			sv, fetchErr := collector.FetchSYSVOLWithACLs(cfg, host, gpos)
			failed("SYSVOL over SMB (use --sysvol with a mounted copy as a fallback)",
				"SYSVOL could not be fetched over SMB; GPO file settings (GPP passwords, security templates, Registry.pol) were not read.", fetchErr)
			if fetchErr == nil {
				svCopy = sv
				defer sv.Cleanup()
				sysvolRoot, sysvolShown = sv.Root, sv.UNCRoot
				data.SysvolACLs, data.SysvolACLsCollected = sv.ACLs, sv.ACLsOK
				cov.SysvolACLsCut = sv.ACLsCut
				if !sv.ACLsOK {
					cov.Notes = append(cov.Notes, "SYSVOL file permissions could not be read; SYSVOL permission rules were not evaluated.")
				}
				if note := sysvolCapNote(sv); note != "" {
					term.Printf("[!] %s\n", note)
					cov.Notes = append(cov.Notes, note)
				}
			}
		}
	}
	if sysvolRoot != "" {
		sv, svErr := collector.WalkSYSVOLAs(sysvolRoot, sysvolShown, gpos)
		// Everything needed is parsed now: drop the SMB copy (cpassword files, scripts) at once
		// instead of at the end of the scan.
		svCopy.Cleanup()
		failed("SYSVOL", "SYSVOL policy files could not be read.", svErr)
		if sv != nil {
			if svCopy != nil {
				sv.Gaps.Add(svCopy.Gaps)
			}
			for _, note := range []string{sysvolUnreadNote(&sv.Gaps), sysvolLimitNote(&sv.Gaps)} {
				if note != "" {
					term.Printf("[!] %s\n", listCell(note))
					cov.Notes = append(cov.Notes, note)
				}
			}
			gpos = collector.ApplyToGPOs(gpos, sv)
			data.SysvolOrphanFolders, data.SysvolListed = sv.OrphanFolders, sv.Listed
			data.NetlogonScanned, data.NetlogonScripts = sv.NetlogonListed, sv.NetlogonScripts
			markSysvolCut(data, cov, &sv.Gaps)
			for _, f := range sv.NetlogonCredentials {
				data.LogonScriptCredentials = append(data.LogonScriptCredentials,
					model.LogonScriptCredential{File: f.File, LineNum: f.LineNum, Reason: f.Reason, Line: f.Line})
			}
			cov.Sysvol = sv.GPOsFound > 0 && sv.FilesParsed > 0
			if !cov.Sysvol {
				cov.Notes = append(cov.Notes, "No GPO policy files were found under the SYSVOL path; GPO file settings were not read.")
			} else if missing := len(gpos) - sv.GPOsFound - len(sv.Gaps.Folders); missing > 0 {
				cov.Notes = append(cov.Notes, fmt.Sprintf("%d GPO folder(s) were missing from SYSVOL.", missing))
			}
			for _, e := range sv.Errors {
				logWarn("SYSVOL file", errors.New(listCell(e)))
			}
			if len(sv.Errors) > 0 {
				cov.Notes = append(cov.Notes, fmt.Sprintf("%d SYSVOL policy file(s) could not be parsed.", len(sv.Errors)))
			}
		}
	} else if note := sysvolSkipNote(cfg); note != "" {
		if cfg.Profile != model.ProfilePassive {
			term.Printf("[!] %s\n", note)
		}
		cov.Notes = append(cov.Notes, note)
	}
	data.GPOs = gpos

	fgpps, fgppErr := c.CollectFGPPs()
	failed("FGPPs", "Fine-grained password policies could not be read.", fgppErr)
	data.FGPPs = fgpps
	data.FGPPsCollected = fgppErr == nil

	gmsas, gmsaErr := c.CollectGMSAs()
	failed("gMSAs", "Group managed service accounts could not be read.", gmsaErr)
	data.GMSAs = gmsas
	data.GMSAsCollected = gmsaErr == nil

	dmsas, dmsaErr := c.CollectDMSAs()
	failed("dMSAs", "Delegated managed service accounts (dMSAs) could not be read.", dmsaErr)
	data.DMSAs, data.DMSAsCollected = dmsas, dmsaErr == nil

	kdsKeys, kdsErr := c.CollectKDSRootKeys()
	failed("KDS root keys", "KDS root key objects could not be read.", kdsErr)
	data.KDSRootKeys, data.KDSRootKeysCollected = kdsKeys, kdsErr == nil

	shadows, shadowACL, shadowErr := c.CollectShadowPrincipals()
	failed("shadow principals", "PAM shadow principals could not be read.", shadowErr)
	data.ShadowPrincipals, data.ShadowContainerACL, data.ShadowPrincipalsCollected = shadows, shadowACL, shadowErr == nil

	authPols, authSilos, authErr := c.CollectAuthNPolicies()
	failed("authentication policies", "Authentication policies and silos could not be read.", authErr)
	data.AuthNPolicies, data.AuthNSilos, data.AuthNPoliciesCollected = authPols, authSilos, authErr == nil

	if delACL, delErr := c.CollectDeletedObjectsACL(); delErr == nil {
		data.DeletedObjectsACL = delACL
	} else {
		// Expected for non-admin scans: the container is not readable to ordinary users.
		logWarn("Deleted Objects container (Windows hides its permissions from administrators too by default)", delErr)
	}

	roamDNs, roamErr := c.CollectCredentialRoamingDNs()
	failed("credential roaming attributes", "Credential roaming attributes could not be searched.", roamErr)
	if roamErr == nil {
		collector.FDMarkCredentialRoaming(data.Accounts, roamDNs)
		cov.CredentialRoaming = true
	}

	zones, dnsErr := c.CollectDNSZones()
	failed("DNS zones", "AD-integrated DNS zones could not be fully read.", dnsErr)
	data.DNSZones = zones
	cov.DNSZones = dnsErr == nil

	bitlockerACLs, bitlockerErr := c.CollectBitLockerRecovery()
	failed("BitLocker recovery objects", "BitLocker recovery object permissions could not be read.", bitlockerErr)
	data.BitLockerRecoveryACLs = bitlockerACLs

	dsh, dshErr := c.GetDSHeuristics()
	failed("dSHeuristics", "The forest dSHeuristics setting could not be read.", dshErr)
	data.DSHeuristics = dsh
	data.DSHeuristicsCollected = dshErr == nil

	if gpoErr == nil {
		cov.HiddenGPOs, cov.UncheckedGPOs = c.CheckLinkedGPOs(data)
		if len(cov.HiddenGPOs) > 0 {
			note := fmt.Sprintf("%d linked GPO(s) exist but may not be read by the scan account, so their settings are not known: %s.", len(cov.HiddenGPOs), strings.Join(cov.HiddenGPOs, ", "))
			term.Printf("[!] %s\n", note)
			cov.Notes = append(cov.Notes, note)
		}
	}

	dispSpecs, dsErr := c.CollectDisplaySpecifiers()
	failed("display specifiers", "Display specifiers could not be read.", dsErr)
	data.DisplaySpecifiers = dispSpecs

	acls, unreadACLs, aclErr := c.CollectCriticalACLs()
	cov.UnreadACLs = unreadACLs
	failed("ACLs", "Permissions on some critical directory objects could not be read ("+checks.ACLKindNames(unreadACLs)+"); rules that found nothing in the rest were not evaluated.", aclErr)
	data.ACLs = acls
	control, unreadControl, controlErr := c.CollectControlACLs()
	cov.UnreadACLs = append(cov.UnreadACLs, unreadControl...)
	failed("ACLs of containers and forest settings", "Permissions on some containers and settings could not be read ("+checks.ACLKindNames(unreadControl)+"); rules that found nothing in the rest were not evaluated.", controlErr)
	data.ACLs = append(data.ACLs, control...)
	if cfg != nil && cfg.AllACLs {
		term.Printf("[*] Collecting DACLs for all users, groups and computers...\n")
		more, moreErr := c.CollectAllObjectACLs(data.ACLs)
		failed("all-object ACLs", "Permissions on all users, groups and computers (--all-acls) could not be read.", moreErr)
		data.ACLs = append(data.ACLs, more...)
		cov.AllACLs = moreErr == nil
	}

	// Groups that hold rights are worth taking over; --all-acls has read them all.
	groupsRead := map[string]bool{}
	readGroupACLs := func() {
		if cov.AllACLs {
			return
		}
		acl.ResolveScanPrincipals(data) // names the attributes of the forest's own schema GUIDs
		var sids []string
		for _, sid := range checks.GroupsWithRights(data) {
			if !groupsRead[sid] {
				groupsRead[sid] = true
				sids = append(sids, sid)
			}
		}
		more, groupErr := c.CollectGroupACLs(sids, data.ACLs)
		failed("ACLs of groups that hold rights", "Permissions on some groups that hold rights could not be read.", groupErr)
		data.ACLs = append(data.ACLs, more...)
	}
	readGroupACLs()

	wmiFilters, wmiErr := c.CollectWMIFilters()
	failed("WMI filters", "Group Policy WMI filters could not be read; WMI filter rules were not evaluated and filtered GPOs were treated as applying.", wmiErr)
	data.WMIFilters, data.WMIFiltersCollected = wmiFilters, wmiErr == nil

	// SCCM footprint (System Management container, sites, management points, WDS PXE servers).
	sccm, sccmACL, sccmErr := c.CollectSCCM()
	failed("SCCM discovery", "Configuration Manager objects (System Management container) could not be read; SCCM rules were not evaluated.", sccmErr)
	if sccmErr == nil {
		data.SCCM = sccm
		if sccmACL != nil {
			data.ACLs = append(data.ACLs, *sccmACL)
		}
	}

	// Replication metadata of the domain root, AdminSDHolder and sensitive objects: read-only
	// base searches of a constructed attribute (last backup, fake password changes, recent
	// changes to sensitive attributes).
	acl.MarkPrivileged(data)
	replMeta, replErr := c.CollectReplMetadata(collector.ReplMetadataTargets(data, c.BaseDN()))
	replNote := "Replication metadata (msDS-ReplAttributeMetaData) could not be read; backup age, pwdLastSet and recent-change rules were not evaluated."
	if len(replMeta) > 0 {
		replNote = "Replication metadata (msDS-ReplAttributeMetaData) was read for some objects only; pwdLastSet and recent-change rules that found nothing there were not evaluated."
	}
	failed("replication metadata", replNote, replErr)
	data.ReplMetadata, data.ReplMetadataCollected = replMeta, replErr == nil || len(replMeta) > 0
	cov.ReplMetadata = replErr == nil
	if c.Lost() != nil {
		cov.Notes = append(cov.Notes, "The domain controller stopped answering during the scan. What was not read by then is missing, and rules that need it were not evaluated.")
	}

	if cfg != nil && cfg.Profile == model.ProfileFull {
		term.Printf("[*] Running DC network probes...\n")
		var probed int
		data.DCs, probed = c.RunDCProbes(data.DCs, *cfg)
		cov.DCProbes = probed > 0
		term.Printf("[*] Reading replication status and SYSVOL versions from each DC...\n")
		c.RunReplicationProbes(data.DCs, *cfg)
		c.RunSysvolVersionProbes(data.DCs, data.GPOs, *cfg)
		if probed == 0 && colRealDCs(data.DCs) > 0 {
			cov.Notes = append(cov.Notes, "No domain controller answered the network probes; DC wire and registry checks were not evaluated.")
		} else if probed < colRealDCs(data.DCs) {
			cov.Notes = append(cov.Notes, fmt.Sprintf("%d of %d domain controllers could not be probed.", colRealDCs(data.DCs)-probed, colRealDCs(data.DCs)))
		}
		if len(data.DNSZones) > 0 {
			var zonesProbed int
			data.DNSZones, zonesProbed = c.RunDNSZoneTransferProbes(data.DNSZones, data.DCs)
			if zonesProbed == 0 {
				cov.Notes = append(cov.Notes, "No domain controller answered the DNS zone transfer probe; zone transfer exposure was not evaluated.")
			}
		}
		if total := len(adcs.EnterpriseCAs(data)); total > 0 {
			var reached int
			data.CAs, reached = collector.RunCAProbesCount(data.CAs, *cfg)
			cov.CAProbes = reached > 0
			if reached < total {
				cov.Notes = append(cov.Notes, fmt.Sprintf("%d of %d certificate authorities could not be probed.", total-reached, total))
			}
		}
		if data.Domain != nil && len(data.GPOs) > 0 {
			data.Domain.WSUSTLSProbed, data.Domain.WSUSWeakTLS = collector.RunWSUSProbes(data.GPOs)
		}
	}

	if cfg != nil && cfg.SweepHosts {
		term.Printf("[*] Sweeping reachable hosts over SMB for sessions & local admin groups...\n")
		var sw collector.SweepStats
		data.Computers, data.DCs, sw = collector.SweepHosts(data.Computers, data.DCs, *cfg)
		term.Printf("[+] Host sweep: %d/%d reachable (%d sessions, %d local-group memberships)\n",
			sw.Reachable, sw.Attempted, sw.Sessions, sw.LocalGroups)
		cov.HostSweep = sw.Reachable > 0
		readGroupACLs() // the sweep shows which groups are local administrators
		if sw.Attempted > 0 && sw.Reachable < sw.Attempted {
			cov.Notes = append(cov.Notes, fmt.Sprintf("Host sweep reached %d of %d hosts.", sw.Reachable, sw.Attempted))
		}
	}

	if cfg != nil && cfg.SearchShares {
		if cfg.CCachePath != "" || cfg.Username == "" || (!cfg.PasswordSet && cfg.Password == "" && cfg.NTHash == "") {
			cov.Notes = append(cov.Notes, "Network shares were not searched: --search-shares needs a user name with a password or --nthash.")
			term.Println("[!] --search-shares needs --username with --password or --nthash; skipped")
		} else {
			term.Println("[*] Searching text files on network shares for passwords...")
			s := collector.SearchShares(data, *cfg)
			data.ShareSearch = s
			term.Printf("[+] Share search: %d/%d hosts, %d readable shares, %d files read, %d lines with credentials\n",
				s.Reached, s.Hosts, s.Shares, s.Files, len(s.Findings))
			if len(s.Truncated) > 0 {
				cov.Notes = append(cov.Notes, "The share search was incomplete (a size, depth or time limit, or a read error) on: "+strings.Join(s.Truncated, ", ")+".")
			}
			if s.Reached < s.Hosts {
				cov.Notes = append(cov.Notes, fmt.Sprintf("The share search reached %d of %d hosts.", s.Reached, s.Hosts))
			}
		}
	}

	term.Printf("[+] Collected: %d users, %d computers, %d groups, %d GPOs, %d CAs\n",
		len(data.Accounts), len(data.Computers), len(data.Groups), len(data.GPOs), len(data.CAs))

	return data, nil
}

// checkRead refuses a live scan that returned no user, group, computer or DC. Every domain has all
// of them, so the logon was not allowed to read them and there is nothing to check. When only some
// kinds are missing it says so in the scan's notes.
func checkRead(cfg *model.ScanConfig, data *model.ScanData) error {
	if data.HasDirectory() {
		for _, k := range []struct {
			name string
			n    int
		}{{"users", len(data.Accounts)}, {"groups", len(data.Groups)}, {"domain controllers", len(data.DCs)}} {
			if k.n == 0 {
				note := "No " + k.name + " could be read, though every domain has them; the score is left out and checks about them prove nothing."
				term.Printf("[!] %s\n", note)
				if data.Coverage != nil {
					data.Coverage.Notes = append(data.Coverage.Notes, note)
				}
			}
		}
		return nil
	}
	hint := "check that the account may read the directory and that --domain and --server are right"
	if cfg.Username == "" && cfg.CCachePath == "" && cfg.BoundAs == "" {
		hint = "no credential was used and the directory does not show its objects to anonymous readers: log on with --username and --password, --nthash, --ccache or --cert"
	}
	return errors.New("no users, groups, computers or domain controllers could be read, so nothing was checked or saved: " + hint)
}

// colAnyTemplateACL reports whether at least one certificate template's DACL was read.
func colAnyTemplateACL(ts []model.CertTemplate) bool {
	for _, t := range ts {
		if len(t.ACEs) > 0 {
			return true
		}
	}
	return false
}

// colRealDCs counts DC entries that are real DCs (not the Entra Kerberos server object).
func colRealDCs(dcs []model.DomainController) int {
	n := 0
	for _, dc := range dcs {
		if !dc.IsEntraKerberos() {
			n++
		}
	}
	return n
}

// defaultDB is where scans are kept without --db: $KAD_DB when set, so scans started from
// different folders end up in one place, else keylinead.db in the current folder.
func defaultDB() string {
	if p := os.Getenv("KAD_DB"); p != "" {
		return p
	}
	return "keylinead.db"
}

func absPath(p string) string {
	if a, err := filepath.Abs(p); err == nil {
		return a
	}
	return p
}
