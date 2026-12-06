package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/elangrr/aegis/internal/analyzer"
	"github.com/elangrr/aegis/internal/config"
	"github.com/elangrr/aegis/internal/fetcher"
	"github.com/elangrr/aegis/internal/report"
	"github.com/elangrr/aegis/internal/rules"
	"github.com/elangrr/aegis/internal/web"
)

const (
	versionString     = "aegis v0.1.0"
	defaultConfigFile = ".aegis.toml"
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
	case "serve":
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
  serve    Start the local web playground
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
	)

	fs.StringVar(&configPath, "config", "", "path to .aegis.toml (auto-loads .aegis.toml in CWD if present)")
	fs.StringVar(&formatStr, "format", string(report.FormatText), "output format: text, json, or sarif")
	fs.StringVar(&minSeverity, "min-severity", "", "minimum severity to report: info, low, medium, high, or critical")
	fs.StringVar(&failOnStr, "fail-on", string(analyzer.SeverityHigh), "exit 1 if any finding meets or exceeds severity (info, low, medium, high, critical, or none)")
	fs.BoolVar(&includeTests, "include-tests", false, "include *_test.gno files")
	fs.BoolVar(&realmMode, "realm", false, "treat target as a live gno.land/r/... realm path")
	fs.StringVar(&rpcURL, "rpc", "", "RPC endpoint for -realm (defaults to config rpc_url)")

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

	if !failOnNone && analyzer.SeverityRank(res.MaxSeverity()) >= analyzer.SeverityRank(failOnSev) {
		return 1
	}
	return 0
}

func runServe(args []string, stdout, stderr io.Writer, ruleSet []analyzer.Rule) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		addr       string
		configPath string
	)
	fs.StringVar(&addr, "addr", "127.0.0.1:8080", "listen address for the web playground")
	fs.StringVar(&configPath, "config", "", "path to .aegis.toml (auto-loads .aegis.toml in CWD if present)")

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

	cfg, err := loadConfig(configPath)
	if err != nil {
		fmt.Fprintf(stderr, "aegis serve: %v\n", err)
		return 1
	}

	eng := analyzer.NewEngine(ruleSet)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	displayAddr := addr
	if strings.HasPrefix(displayAddr, ":") {
		displayAddr = "127.0.0.1" + displayAddr
	}
	fmt.Fprintf(stdout, "aegis web playground listening on http://%s\n", displayAddr)

	if err := web.Serve(ctx, addr, eng, cfg); err != nil {
		fmt.Fprintf(stderr, "aegis serve: %v\n", err)
		return 1
	}
	return 0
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
