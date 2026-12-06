package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/elangrr/aegis/internal/analyzer"
	"github.com/elangrr/aegis/internal/attest"
	"github.com/elangrr/aegis/internal/config"
	"github.com/elangrr/aegis/internal/fetcher"
	"github.com/elangrr/aegis/internal/fuzzer"
	"github.com/elangrr/aegis/internal/mcp"
	"github.com/elangrr/aegis/internal/report"
	"github.com/elangrr/aegis/internal/rules"
	"github.com/elangrr/aegis/internal/web"
)

const (
	versionString     = "aegis v0.1.0"
	defaultConfigFile = ".aegis.toml"
	defaultServeAddr  = "127.0.0.1:47310"
)

const starterConfigTOML = `# aegis configuration file
# Minimum severity to report: info, low, medium, high, critical
min_severity = "info"

# Rule IDs to disable (for example ["AEG011"])
disabled_rules = []

# File globs or directory names to skip
exclude = [
  "*_filetest.gno",
]

# Set to true to also scan *_test.gno files
include_tests = false

# Default RPC endpoint for "aegis scan -realm"
rpc_url = "https://rpc.gno.land:443"

[severity_overrides]
# AEG009 = "high"
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	return runWithRules(args, stdout, stderr, rules.All())
}

func runWithRules(args []string, stdout, stderr io.Writer, ruleSet []analyzer.Rule) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "scan":
		return runScan(args[1:], stdout, stderr, ruleSet)
	case "attest":
		return runAttest(args[1:], stdout, stderr, ruleSet)
	case "fuzz":
		return runFuzz(args[1:], stdout, stderr)
	case "mcp":
		return runMCP(args[1:], stdout, stderr, ruleSet)
	case "serve", "server":
		return runServe(args[1:], stdout, stderr, ruleSet)
	case "rules":
		return runRules(args[1:], stdout, stderr, ruleSet)
	case "init":
		return runInit(args[1:], stdout, stderr)
	case "version", "-v", "--version":
		fmt.Fprintln(stdout, versionString)
		return 0
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "aegis: unknown command %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  aegis <command> [flags]

Commands:
  scan     Analyze local .gno files or a live Gno.land realm
  attest   Generate a key-free audit attestation for gnokey or Adena
  fuzz     Run dynamic adversarial fuzzing against exported realm functions
  mcp      Start the stdio JSON-RPC 2.0 MCP server for AI coding agents
  serve    Start the local web UI and Onyx Security Explorer
  rules    List built-in security rules
  init     Create a starter .aegis.toml in the current directory
  version  Print version information

Run "aegis <command> -h" for command-specific flags.
`)
}

func loadConfig(configPath string) (config.Config, error) {
	if strings.TrimSpace(configPath) != "" {
		return config.Load(configPath)
	}
	if _, err := os.Stat(defaultConfigFile); err == nil {
		return config.Load(defaultConfigFile)
	} else if !errors.Is(err, os.ErrNotExist) {
		return config.Config{}, fmt.Errorf("stat %s: %w", defaultConfigFile, err)
	}
	return config.Default(), nil
}

func buildOptions(cfg config.Config, minSeverityOverride string, includeTestsFlag bool) (analyzer.Options, error) {
	minSev := cfg.MinSeverity
	if strings.TrimSpace(minSeverityOverride) != "" {
		parsed, ok := analyzer.ParseSeverity(minSeverityOverride)
		if !ok {
			return analyzer.Options{}, fmt.Errorf("invalid -min-severity %q (expected info, low, medium, high, or critical)", minSeverityOverride)
		}
		minSev = parsed
	}

	disabled := make(map[string]bool, len(cfg.DisabledRules))
	for _, id := range cfg.DisabledRules {
		if trimmed := strings.ToUpper(strings.TrimSpace(id)); trimmed != "" {
			disabled[trimmed] = true
		}
	}

	overrides := make(map[string]analyzer.Severity, len(cfg.SeverityOverrides))
	for k, v := range cfg.SeverityOverrides {
		if trimmed := strings.ToUpper(strings.TrimSpace(k)); trimmed != "" {
			overrides[trimmed] = v
		}
	}

	return analyzer.Options{
		MinSeverity:       minSev,
		DisabledRules:     disabled,
		SeverityOverrides: overrides,
		IncludeTests:      cfg.IncludeTests || includeTestsFlag,
		IsExcluded:        cfg.IsExcluded,
	}, nil
}

func runScan(args []string, stdout, stderr io.Writer, ruleSet []analyzer.Rule) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		configPath   string
		formatStr    string
		minSeverity  string
		failOnStr    string
		includeTests bool
		realmMode    bool
		rpcURL       string
		showScore    bool
	)

	fs.StringVar(&configPath, "config", "", "path to .aegis.toml (auto-loads .aegis.toml in CWD if present)")
	fs.StringVar(&formatStr, "format", string(report.FormatText), "output format: text, json, or sarif")
	fs.StringVar(&minSeverity, "min-severity", "", "minimum severity to report: info, low, medium, high, or critical")
	fs.StringVar(&failOnStr, "fail-on", string(analyzer.SeverityHigh), "exit 1 if any finding meets or exceeds severity (info, low, medium, high, critical, or none)")
	fs.BoolVar(&includeTests, "include-tests", false, "include *_test.gno files")
	fs.BoolVar(&realmMode, "realm", false, "treat target as a live gno.land/r/... realm path")
	fs.StringVar(&rpcURL, "rpc", "", "RPC endpoint for -realm (defaults to config rpc_url)")
	fs.BoolVar(&showScore, "score", false, "print deterministic security score and grade (text format)")

	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: aegis scan [flags] <path-or-realm>")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	format, ok := report.ParseFormat(formatStr)
	if !ok {
		fmt.Fprintf(stderr, "aegis scan: invalid -format %q (expected text, json, or sarif)\n", formatStr)
		return 2
	}

	failOnNone := strings.EqualFold(strings.TrimSpace(failOnStr), "none")
	var failOnSev analyzer.Severity
	if !failOnNone {
		var valid bool
		failOnSev, valid = analyzer.ParseSeverity(failOnStr)
		if !valid {
			fmt.Fprintf(stderr, "aegis scan: invalid -fail-on %q (expected info, low, medium, high, critical, or none)\n", failOnStr)
			return 2
		}
	}

	if fs.NArg() > 1 {
		fmt.Fprintln(stderr, "aegis scan: expected at most one target path or realm")
		return 2
	}

	target := "."
	if fs.NArg() == 1 {
		target = fs.Arg(0)
	} else if realmMode {
		fmt.Fprintln(stderr, "aegis scan: -realm requires a realm path argument (for example gno.land/r/demo/boards)")
		return 2
	}

	cfg, err := loadConfig(configPath)
	if err != nil {
		fmt.Fprintf(stderr, "aegis scan: %v\n", err)
		return 1
	}

	opts, err := buildOptions(cfg, minSeverity, includeTests)
	if err != nil {
		fmt.Fprintf(stderr, "aegis scan: %v\n", err)
		return 2
	}

	eng := analyzer.NewEngine(ruleSet)

	var res *analyzer.Result
	if realmMode {
		endpoint := strings.TrimSpace(rpcURL)
		if endpoint == "" {
			endpoint = cfg.RPCURL
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		fetched, fetchErr := fetcher.FetchRealm(ctx, target, endpoint)
		if fetchErr != nil {
			fmt.Fprintf(stderr, "aegis scan: fetch realm %s: %v\n", target, fetchErr)
			return 1
		}
		realmTarget := fetched.RealmPath
		if realmTarget == "" {
			realmTarget = target
		}
		res = eng.AnalyzeFiles(realmTarget, fetched.Files, opts)
	} else {
		var scanErr error
		res, scanErr = eng.AnalyzePath(target, opts)
		if scanErr != nil {
			fmt.Fprintf(stderr, "aegis scan: %v\n", scanErr)
			return 1
		}
	}

	if err := report.Write(stdout, res, eng.Rules(), format); err != nil {
		fmt.Fprintf(stderr, "aegis scan: write report: %v\n", err)
		return 1
	}

	if showScore && format == report.FormatText {
		sc := attest.ComputeScore(res)
		fmt.Fprintf(stdout, "Score: %d/100 (Grade %s) [critical: %d, high: %d, medium: %d, low: %d, info: %d]\n",
			sc.Score, sc.Grade, sc.Critical, sc.High, sc.Medium, sc.Low, sc.Info)
	}

	if !failOnNone && analyzer.SeverityRank(res.MaxSeverity()) >= analyzer.SeverityRank(failOnSev) {
		return 1
	}
	return 0
}

type attestJSONOutput struct {
	Attestation  attest.Attestation  `json:"attestation"`
	GnokeyCmd    string              `json:"gnokey_cmd"`
	AdenaPayload attest.AdenaPayload `json:"adena_payload"`
}

func runAttest(args []string, stdout, stderr io.Writer, ruleSet []analyzer.Rule) int {
	fs := flag.NewFlagSet("attest", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		configPath   string
		realmMode    bool
		realmPath    string
		registryPath string
		keyName      string
		rpcURL       string
		formatStr    string
		minSeverity  string
		includeTests bool
	)

	fs.StringVar(&configPath, "config", "", "path to .aegis.toml (auto-loads .aegis.toml in CWD if present)")
	fs.BoolVar(&realmMode, "realm", false, "fetch live realm over RPC instead of scanning a local path")
	fs.StringVar(&realmPath, "realm-path", "", "realm path to record in the attestation (for example gno.land/r/demo/vault)")
	fs.StringVar(&registryPath, "registry", attest.DefaultRegistryPath, "on-chain Aegis Registry realm path")
	fs.StringVar(&keyName, "key", "<your-key>", "gnokey account name placeholder for the generated command")
	fs.StringVar(&rpcURL, "rpc", "", "RPC endpoint (defaults to config rpc_url)")
	fs.StringVar(&formatStr, "format", "text", "output format: text, json, or adena")
	fs.StringVar(&minSeverity, "min-severity", "", "minimum severity to report: info, low, medium, high, or critical")
	fs.BoolVar(&includeTests, "include-tests", false, "include *_test.gno files")

	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: aegis attest [flags] <path-or-realm>")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	format := strings.ToLower(strings.TrimSpace(formatStr))
	switch format {
	case "text", "json", "adena":
	default:
		fmt.Fprintf(stderr, "aegis attest: invalid -format %q (expected text, json, or adena)\n", formatStr)
		return 2
	}

	if fs.NArg() > 1 {
		fmt.Fprintln(stderr, "aegis attest: expected at most one target path or realm")
		return 2
	}

	target := "."
	if fs.NArg() == 1 {
		target = fs.Arg(0)
	} else if realmMode {
		fmt.Fprintln(stderr, "aegis attest: -realm requires a realm path argument (for example gno.land/r/demo/boards)")
		return 2
	}

	cfg, err := loadConfig(configPath)
	if err != nil {
		fmt.Fprintf(stderr, "aegis attest: %v\n", err)
		return 1
	}

	opts, err := buildOptions(cfg, minSeverity, includeTests)
	if err != nil {
		fmt.Fprintf(stderr, "aegis attest: %v\n", err)
		return 2
	}

	endpoint := strings.TrimSpace(rpcURL)
	if endpoint == "" {
		endpoint = cfg.RPCURL
	}

	registry := strings.TrimSpace(registryPath)
	if registry == "" {
		registry = attest.DefaultRegistryPath
	}

	var (
		files         map[string][]byte
		resolvedRealm string
	)

	if realmMode {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		fetched, fetchErr := fetcher.FetchRealm(ctx, target, endpoint)
		if fetchErr != nil {
			fmt.Fprintf(stderr, "aegis attest: fetch realm %s: %v\n", target, fetchErr)
			return 1
		}
		files = fetched.Files
		resolvedRealm = strings.TrimSpace(realmPath)
		if resolvedRealm == "" {
			resolvedRealm = fetched.RealmPath
		}
		if resolvedRealm == "" {
			resolvedRealm = target
		}
	} else {
		resolvedRealm = strings.TrimSpace(realmPath)
		if resolvedRealm == "" {
			resolvedRealm = inferRealmPath(target)
		}
		if resolvedRealm == "" {
			fmt.Fprintf(stderr, "aegis attest: -realm-path is required when it cannot be inferred from %q\n", target)
			return 2
		}
		if norm, normErr := fetcher.NormalizeRealmPath(resolvedRealm); normErr == nil {
			resolvedRealm = norm
		}

		var collectErr error
		files, collectErr = collectLocalGnoFiles(target, opts)
		if collectErr != nil {
			fmt.Fprintf(stderr, "aegis attest: %v\n", collectErr)
			return 1
		}
		if len(files) == 0 {
			fmt.Fprintf(stderr, "aegis attest: no .gno files found in %q\n", target)
			return 1
		}
	}

	eng := analyzer.NewEngine(ruleSet)
	res := eng.AnalyzeFiles(resolvedRealm, files, opts)

	att := attest.BuildAttestation(resolvedRealm, files, res, report.Version)
	gnokeyCmd := attest.FormatGnokeyCommand(att, registry, keyName, endpoint)
	adenaPayload := attest.BuildAdenaPayload(att, registry)

	switch format {
	case "text":
		fmt.Fprintf(stdout, "Realm:       %s\n", att.RealmPath)
		fmt.Fprintf(stdout, "Source Hash: %s\n", att.SourceHash)
		fmt.Fprintf(stdout, "Score:       %d/100 (Grade %s) [critical: %d, high: %d, medium: %d, low: %d, info: %d]\n",
			att.Score.Score, att.Score.Grade,
			att.Score.Critical, att.Score.High, att.Score.Medium, att.Score.Low, att.Score.Info)
		fmt.Fprintf(stdout, "Files:       %d\n", att.FilesScanned)
		fmt.Fprintf(stdout, "\nPublish attestation with gnokey (key-free; run locally with your own account):\n  %s\n", gnokeyCmd)
		return 0
	case "json":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		if err := enc.Encode(attestJSONOutput{
			Attestation:  att,
			GnokeyCmd:    gnokeyCmd,
			AdenaPayload: adenaPayload,
		}); err != nil {
			fmt.Fprintf(stderr, "aegis attest: encode json: %v\n", err)
			return 1
		}
		return 0
	case "adena":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		if err := enc.Encode(adenaPayload); err != nil {
			fmt.Fprintf(stderr, "aegis attest: encode adena payload: %v\n", err)
			return 1
		}
		return 0
	default:
		return 2
	}
}

func collectLocalGnoFiles(target string, opts analyzer.Options) (map[string][]byte, error) {
	info, err := os.Stat(target)
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", target, err)
	}

	files := make(map[string][]byte)
	if !info.IsDir() {
		data, readErr := os.ReadFile(target)
		if readErr != nil {
			return nil, fmt.Errorf("read %s: %w", target, readErr)
		}
		files[filepath.Base(target)] = data
		return files, nil
	}

	err = filepath.WalkDir(target, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "node_modules" || name == "vendor" || name == "target" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".gno") {
			return nil
		}
		base := d.Name()
		if !opts.IncludeTests && (strings.HasSuffix(base, "_test.gno") || strings.HasSuffix(base, "_filetest.gno")) {
			return nil
		}
		if opts.IsExcluded != nil && opts.IsExcluded(path) {
			return nil
		}
		rel, relErr := filepath.Rel(target, path)
		if relErr != nil {
			rel = base
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return fmt.Errorf("read %s: %w", path, readErr)
		}
		files[filepath.ToSlash(rel)] = data
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk %s: %w", target, err)
	}
	return files, nil
}

func inferRealmPath(target string) string {
	dir := target
	if info, err := os.Stat(target); err == nil && !info.IsDir() {
		dir = filepath.Dir(target)
	}

	// 1. Check gno.mod for a module directive.
	if modPath := readGnoModModule(filepath.Join(dir, "gno.mod")); modPath != "" {
		return modPath
	}

	// 2. Look for gno.land/r/... or /r/<ns>/<name> in the path.
	slash := filepath.ToSlash(filepath.Clean(dir))
	if idx := strings.Index(slash, "gno.land/"); idx >= 0 {
		if norm, err := fetcher.NormalizeRealmPath(slash[idx:]); err == nil {
			return norm
		}
	}
	for _, marker := range []string{"/r/", "/p/"} {
		if idx := strings.Index(slash, marker); idx >= 0 {
			candidate := slash[idx+1:]
			if len(strings.Split(candidate, "/")) >= 3 {
				if norm, err := fetcher.NormalizeRealmPath(candidate); err == nil {
					return norm
				}
			}
		}
	}
	if strings.HasPrefix(slash, "r/") || strings.HasPrefix(slash, "p/") {
		if len(strings.Split(slash, "/")) >= 3 {
			if norm, err := fetcher.NormalizeRealmPath(slash); err == nil {
				return norm
			}
		}
	}
	return ""
}

func readGnoModModule(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if rest, ok := strings.CutPrefix(line, "module "); ok {
			fields := strings.Fields(rest)
			if len(fields) > 0 {
				return strings.Trim(fields[0], `"`)
			}
		}
	}
	return ""
}

func runServe(args []string, stdout, stderr io.Writer, ruleSet []analyzer.Rule) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		addr         string
		configPath   string
		tailscale    bool
		rpcURL       string
		workspaceDir string
		detach       bool
		stopDaemon   bool
		statusCheck  bool
		printUnit    bool
	)
	fs.StringVar(&addr, "addr", defaultServeAddr, "listen address for the web UI and Onyx Explorer")
	fs.BoolVar(&tailscale, "tailscale", false, "bind to this host's Tailscale IPv4 address (100.64.0.0/10)")
	fs.StringVar(&configPath, "config", "", "path to .aegis.toml (auto-loads .aegis.toml in CWD if present)")
	fs.StringVar(&rpcURL, "rpc", "", "RPC endpoint for Onyx Explorer and live realm audits (overrides config rpc_url)")
	fs.StringVar(&workspaceDir, "workspace", "", "read-only root directory for VPS folder browsing and scanning (disabled by default)")
	fs.BoolVar(&detach, "detach", false, "run in the background without tmux (writes PID and log to ~/.aegis/)")
	fs.BoolVar(&detach, "d", false, "shorthand for -detach")
	fs.BoolVar(&stopDaemon, "stop", false, "stop a background detached aegis server")
	fs.BoolVar(&statusCheck, "status", false, "check status of a background detached aegis server")
	fs.BoolVar(&printUnit, "systemd", false, "print a ready-to-use systemd unit file for aegis serve")

	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: aegis serve [flags]")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if stopDaemon {
		return stopDetachedServer(stdout, stderr)
	}
	if statusCheck {
		return statusDetachedServer(stdout, stderr)
	}
	if printUnit {
		return printSystemdUnit(stdout, addr, tailscale, configPath, rpcURL, workspaceDir)
	}

	if trimmed := strings.TrimSpace(workspaceDir); trimmed != "" {
		absDir, absErr := filepath.Abs(trimmed)
		if absErr != nil {
			fmt.Fprintf(stderr, "aegis serve: resolve -workspace %q: %v\n", trimmed, absErr)
			return 1
		}
		info, statErr := os.Stat(absDir)
		if statErr != nil {
			fmt.Fprintf(stderr, "aegis serve: invalid -workspace %q: %v\n", absDir, statErr)
			return 1
		}
		if !info.IsDir() {
			fmt.Fprintf(stderr, "aegis serve: invalid -workspace %q: not a directory\n", absDir)
			return 1
		}
		workspaceDir = absDir
	} else {
		workspaceDir = ""
	}

	bindAddr, err := resolveServeAddr(addr, tailscale, detectTailscaleIP)
	if err != nil {
		fmt.Fprintf(stderr, "aegis serve: %v\n", err)
		return 1
	}

	if detach {
		return launchDetachedServer(stdout, stderr, bindAddr, addr, tailscale, configPath, rpcURL, workspaceDir)
	}

	cfg, err := loadConfig(configPath)
	if err != nil {
		fmt.Fprintf(stderr, "aegis serve: %v\n", err)
		return 1
	}
	if trimmed := strings.TrimSpace(rpcURL); trimmed != "" {
		cfg.RPCURL = trimmed
	}

	eng := analyzer.NewEngine(ruleSet)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	displayAddr := bindAddr
	if strings.HasPrefix(displayAddr, ":") {
		displayAddr = "127.0.0.1" + displayAddr
	}
	if tailscale {
		fmt.Fprintf(stdout, "aegis web playground listening on http://%s (tailscale)\n", displayAddr)
	} else {
		fmt.Fprintf(stdout, "aegis web playground listening on http://%s\n", displayAddr)
	}
	if workspaceDir != "" {
		fmt.Fprintf(stdout, "  workspace: %s (read-only)\n", workspaceDir)
	}

	if err := web.ServeWithOptions(ctx, bindAddr, eng, cfg, web.Options{WorkspaceDir: workspaceDir}); err != nil {
		fmt.Fprintf(stderr, "aegis serve: %v\n", err)
		return 1
	}
	return 0
}

func aegisStateDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return "/tmp/aegis", nil
	}
	dir := filepath.Join(home, ".aegis")
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", err
	}
	return dir, nil
}

func launchDetachedServer(stdout, stderr io.Writer, bindAddr, addr string, tailscale bool, configPath, rpcURL, workspaceDir string) int {
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(stderr, "aegis serve: resolve executable: %v\n", err)
		return 1
	}
	dir, err := aegisStateDir()
	if err != nil {
		fmt.Fprintf(stderr, "aegis serve: state dir: %v\n", err)
		return 1
	}
	pidFile := filepath.Join(dir, "aegis.pid")
	logFile := filepath.Join(dir, "aegis.log")

	if existingPID, alive := readAlivePID(pidFile); alive {
		fmt.Fprintf(stderr, "aegis serve: already running in background (pid %d); stop it with `aegis serve -stop`\n", existingPID)
		return 1
	}

	childArgs := []string{"serve", "-addr", addr}
	if tailscale {
		childArgs = append(childArgs, "-tailscale")
	}
	if strings.TrimSpace(configPath) != "" {
		childArgs = append(childArgs, "-config", configPath)
	}
	if strings.TrimSpace(rpcURL) != "" {
		childArgs = append(childArgs, "-rpc", rpcURL)
	}
	if strings.TrimSpace(workspaceDir) != "" {
		childArgs = append(childArgs, "-workspace", workspaceDir)
	}

	lf, err := os.OpenFile(logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		fmt.Fprintf(stderr, "aegis serve: open log %s: %v\n", logFile, err)
		return 1
	}
	defer lf.Close()

	cmd := exec.Command(exe, childArgs...)
	cmd.Stdout = lf
	cmd.Stderr = lf
	cmd.Stdin = nil
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

	if err := cmd.Start(); err != nil {
		fmt.Fprintf(stderr, "aegis serve: start detached process: %v\n", err)
		return 1
	}

	pid := cmd.Process.Pid
	_ = os.WriteFile(pidFile, []byte(strconv.Itoa(pid)+"\n"), 0644)
	_ = cmd.Process.Release()

	displayAddr := bindAddr
	if strings.HasPrefix(displayAddr, ":") {
		displayAddr = "127.0.0.1" + displayAddr
	}
	fmt.Fprintf(stdout, "aegis server started in background (pid %d)\n", pid)
	fmt.Fprintf(stdout, "  url:  http://%s\n", displayAddr)
	if strings.TrimSpace(workspaceDir) != "" {
		fmt.Fprintf(stdout, "  workspace: %s (read-only)\n", workspaceDir)
	}
	fmt.Fprintf(stdout, "  log:  %s\n", logFile)
	fmt.Fprintf(stdout, "  stop: aegis serve -stop\n")
	return 0
}

func readAlivePID(pidFile string) (int, bool) {
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		return 0, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 0 {
		return 0, false
	}
	if err := syscall.Kill(pid, 0); err != nil {
		return pid, false
	}
	return pid, true
}

func stopDetachedServer(stdout, stderr io.Writer) int {
	dir, err := aegisStateDir()
	if err != nil {
		fmt.Fprintf(stderr, "aegis serve: state dir: %v\n", err)
		return 1
	}
	pidFile := filepath.Join(dir, "aegis.pid")
	pid, alive := readAlivePID(pidFile)
	if !alive {
		_ = os.Remove(pidFile)
		fmt.Fprintln(stdout, "aegis server is not running")
		return 0
	}
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		fmt.Fprintf(stderr, "aegis serve: stop pid %d: %v\n", pid, err)
		return 1
	}
	_ = os.Remove(pidFile)
	fmt.Fprintf(stdout, "stopped aegis server (pid %d)\n", pid)
	return 0
}

func statusDetachedServer(stdout, stderr io.Writer) int {
	dir, err := aegisStateDir()
	if err != nil {
		fmt.Fprintf(stderr, "aegis serve: state dir: %v\n", err)
		return 1
	}
	pidFile := filepath.Join(dir, "aegis.pid")
	logFile := filepath.Join(dir, "aegis.log")
	if pid, alive := readAlivePID(pidFile); alive {
		fmt.Fprintf(stdout, "aegis server is running (pid %d, log: %s)\n", pid, logFile)
		return 0
	}
	fmt.Fprintln(stdout, "aegis server is stopped")
	return 1
}

func printSystemdUnit(stdout io.Writer, addr string, tailscale bool, configPath, rpcURL, workspaceDir string) int {
	exe, err := os.Executable()
	if err != nil || strings.Contains(exe, "/go-build") {
		exe = "/usr/local/bin/aegis"
	}
	var execArgs []string
	execArgs = append(execArgs, exe, "serve", "-addr", addr)
	if tailscale {
		execArgs = append(execArgs, "-tailscale")
	}
	if strings.TrimSpace(configPath) != "" {
		execArgs = append(execArgs, "-config", configPath)
	}
	if strings.TrimSpace(rpcURL) != "" {
		execArgs = append(execArgs, "-rpc", rpcURL)
	}
	if trimmed := strings.TrimSpace(workspaceDir); trimmed != "" {
		if abs, absErr := filepath.Abs(trimmed); absErr == nil {
			trimmed = abs
		}
		execArgs = append(execArgs, "-workspace", trimmed)
	}

	fmt.Fprintf(stdout, `[Unit]
Description=Aegis Gno.land Onyx Security Explorer
After=network-online.target tailscaled.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
`, strings.Join(execArgs, " "))
	return 0
}

func resolveServeAddr(addr string, tailscale bool, tsIPFn func() (string, error)) (string, error) {
	if !tailscale {
		return addr, nil
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("invalid -addr %q: %w", addr, err)
	}
	ip, err := tsIPFn()
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(ip, port), nil
}

func detectTailscaleIP() (string, error) {
	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				var ip net.IP
				switch v := a.(type) {
				case *net.IPNet:
					ip = v.IP.To4()
				case *net.IPAddr:
					ip = v.IP.To4()
				}
				if ip != nil && isTailscaleIPv4(ip) {
					return ip.String(), nil
				}
			}
		}
	}

	out, err := exec.Command("tailscale", "ip", "-4").Output()
	if err == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			candidate := strings.TrimSpace(line)
			if ip := net.ParseIP(candidate).To4(); ip != nil {
				return ip.String(), nil
			}
		}
	}

	return "", errors.New("could not find a Tailscale IPv4 address (is Tailscale connected on this machine?)")
}

func isTailscaleIPv4(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	// Tailscale CGNAT range: 100.64.0.0/10 (100.64.0.0 - 100.127.255.255).
	return v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127
}

func runRules(args []string, stdout, stderr io.Writer, ruleSet []analyzer.Rule) int {
	fs := flag.NewFlagSet("rules", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var formatStr string
	fs.StringVar(&formatStr, "format", "text", "output format: text or json")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: aegis rules [-format text|json]")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	eng := analyzer.NewEngine(ruleSet)
	meta := eng.Rules()

	switch strings.ToLower(strings.TrimSpace(formatStr)) {
	case "text":
		tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tSEVERITY\tCATEGORY\tDESCRIPTION")
		for _, r := range meta {
			desc := strings.TrimSpace(r.Description)
			if desc == "" {
				desc = r.Title
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.ID, r.Severity, r.Category, desc)
		}
		if err := tw.Flush(); err != nil {
			fmt.Fprintf(stderr, "aegis rules: %v\n", err)
			return 1
		}
		return 0
	case "json":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		if err := enc.Encode(meta); err != nil {
			fmt.Fprintf(stderr, "aegis rules: %v\n", err)
			return 1
		}
		return 0
	default:
		fmt.Fprintf(stderr, "aegis rules: invalid -format %q (expected text or json)\n", formatStr)
		return 2
	}
}

func runInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: aegis init")
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	f, err := os.OpenFile(defaultConfigFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			fmt.Fprintf(stderr, "aegis init: %s already exists\n", defaultConfigFile)
			return 1
		}
		fmt.Fprintf(stderr, "aegis init: %v\n", err)
		return 1
	}
	defer f.Close()

	if _, err := io.WriteString(f, starterConfigTOML); err != nil {
		fmt.Fprintf(stderr, "aegis init: write %s: %v\n", defaultConfigFile, err)
		return 1
	}

	fmt.Fprintf(stdout, "Created %s\n", defaultConfigFile)
	return 0
}

func runFuzz(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("fuzz", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		maxCases  int
		gnoBin    string
		formatStr string
	)

	fs.IntVar(&maxCases, "max-cases", 8, "maximum generated adversarial cases per exported function")
	fs.StringVar(&gnoBin, "gno-bin", "", "path to gno binary (defaults to gno in PATH)")
	fs.StringVar(&formatStr, "format", "text", "output format: text or json")

	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: aegis fuzz [flags] [dir]")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	format := strings.ToLower(strings.TrimSpace(formatStr))
	if format != "text" && format != "json" {
		fmt.Fprintf(stderr, "aegis fuzz: invalid -format %q (expected text or json)\n", formatStr)
		return 2
	}
	if maxCases <= 0 {
		fmt.Fprintf(stderr, "aegis fuzz: -max-cases must be greater than 0 (got %d)\n", maxCases)
		return 2
	}
	if fs.NArg() > 1 {
		fmt.Fprintln(stderr, "aegis fuzz: expected at most one target directory")
		return 2
	}

	dir := "."
	if fs.NArg() == 1 {
		dir = fs.Arg(0)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	rep, err := fuzzer.Run(ctx, dir, fuzzer.Options{
		GnoBin:   strings.TrimSpace(gnoBin),
		MaxCases: maxCases,
	})
	if err != nil {
		fmt.Fprintf(stderr, "aegis fuzz: %v\n", err)
		return 1
	}

	if format == "json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintf(stderr, "aegis fuzz: encode json: %v\n", err)
			return 1
		}
	} else {
		writeFuzzTextReport(stdout, rep)
	}

	if rep.Error != "" || rep.Panicked > 0 {
		return 1
	}
	return 0
}

func writeFuzzTextReport(w io.Writer, rep *fuzzer.Report) {
	fmt.Fprintf(w, "Target:        %s\n", rep.TargetDir)
	fmt.Fprintf(w, "Targets found: %d\n", rep.TargetsFound)
	fmt.Fprintf(w, "Cases run:     %d\n", rep.CasesRun)
	fmt.Fprintf(w, "Passed:        %d\n", rep.Passed)
	fmt.Fprintf(w, "Panicked:      %d\n", rep.Panicked)
	if rep.Error != "" {
		fmt.Fprintf(w, "Error:         %s\n", rep.Error)
	}

	if len(rep.Cases) > 0 {
		fmt.Fprintln(w)
		for _, c := range rep.Cases {
			status := "PASS"
			if c.Panicked {
				status = "PANIC"
			} else if !c.Passed {
				status = "FAIL"
			}
			gasInfo := ""
			if c.Gas > 0 {
				gasInfo = fmt.Sprintf(" (gas: %d)", c.Gas)
			}
			inputInfo := ""
			if strings.TrimSpace(c.Input) != "" {
				inputInfo = fmt.Sprintf(" input=%s", c.Input)
			}
			fmt.Fprintf(w, "  [%s] %s / %s%s%s\n", status, c.Function, c.CaseName, inputInfo, gasInfo)
			if c.Panicked && strings.TrimSpace(c.Output) != "" {
				for _, line := range strings.Split(strings.TrimSpace(c.Output), "\n") {
					fmt.Fprintf(w, "         %s\n", line)
				}
			}
		}
	}
}

func runMCP(args []string, stdout, stderr io.Writer, ruleSet []analyzer.Rule) int {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		configPath string
		rpcURL     string
	)

	fs.StringVar(&configPath, "config", "", "path to .aegis.toml (auto-loads .aegis.toml in CWD if present)")
	fs.StringVar(&rpcURL, "rpc", "", "RPC endpoint override (defaults to config rpc_url)")

	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: aegis mcp [flags]")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "aegis mcp: unexpected positional arguments")
		return 2
	}

	cfg, err := loadConfig(configPath)
	if err != nil {
		fmt.Fprintf(stderr, "aegis mcp: %v\n", err)
		return 1
	}
	if trimmed := strings.TrimSpace(rpcURL); trimmed != "" {
		cfg.RPCURL = trimmed
	}

	eng := analyzer.NewEngine(ruleSet)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := mcp.NewServer(eng, cfg).ServeStdio(ctx, os.Stdin, stdout); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(stderr, "aegis mcp: %v\n", err)
		return 1
	}
	return 0
}
