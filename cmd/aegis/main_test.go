package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/elangrr/aegis/internal/analyzer"
	"github.com/elangrr/aegis/internal/attest"
	"github.com/elangrr/aegis/internal/config"
)

type testRule struct {
	meta analyzer.RuleMetadata
	line int
}

func (r testRule) Meta() analyzer.RuleMetadata { return r.meta }

func (r testRule) Check(ctx *analyzer.FileContext) []analyzer.Finding {
	return []analyzer.Finding{{
		RuleID:     r.meta.ID,
		Title:      r.meta.Title,
		Category:   r.meta.Category,
		Severity:   r.meta.Severity,
		File:       ctx.Path,
		Line:       r.line,
		Column:     1,
		EndLine:    r.line,
		Message:    r.meta.Description,
		Suggestion: r.meta.Suggestion,
		Snippet:    ctx.LineText(r.line),
	}}
}

func sampleTestRules() []analyzer.Rule {
	return []analyzer.Rule{
		testRule{
			meta: analyzer.RuleMetadata{
				ID:          "AEG001",
				Title:       "Missing auth",
				Category:    "auth",
				Severity:    analyzer.SeverityHigh,
				Description: "Exported function lacks caller check.",
				Suggestion:  "Check runtime.PreviousRealm().Address().",
			},
			line: 3,
		},
		testRule{
			meta: analyzer.RuleMetadata{
				ID:          "AEG005",
				Title:       "Unbounded loop",
				Category:    "dos",
				Severity:    analyzer.SeverityMedium,
				Description: "Loop has no bound.",
				Suggestion:  "Add pagination.",
			},
			line: 4,
		},
	}
}

func writeSampleGno(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "vault.gno")
	src := "package vault\n\nfunc SetOwner() {\n\tfor i := 0; i < 10; i++ {}\n}\n"
	if err := os.WriteFile(p, []byte(src), 0644); err != nil {
		t.Fatalf("write sample gno: %v", err)
	}
	return p
}

func TestRunVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"version"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (stderr: %s)", code, stderr.String())
	}
	if strings.TrimSpace(stdout.String()) != "aegis v0.1.0" {
		t.Fatalf("unexpected version output: %q", stdout.String())
	}
}

func TestRunInit(t *testing.T) {
	origDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	tmp := t.TempDir()
	if err := os.Chdir(tmp); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(origDir) })

	var stdout, stderr bytes.Buffer
	code := run([]string{"init"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("first init failed with code %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), ".aegis.toml") {
		t.Errorf("expected confirmation in stdout, got %q", stdout.String())
	}

	if _, err := config.Load(filepath.Join(tmp, ".aegis.toml")); err != nil {
		t.Fatalf("generated .aegis.toml failed to parse: %v", err)
	}

	// Second init must refuse to overwrite.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"init"}, &stdout, &stderr)
	if code == 0 {
		t.Fatalf("expected non-zero exit when .aegis.toml already exists")
	}
	if !strings.Contains(stderr.String(), "already exists") {
		t.Errorf("expected already exists message, got %q", stderr.String())
	}
}

func TestRunRules(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := runWithRules([]string{"rules"}, &stdout, &stderr, sampleTestRules())
	if code != 0 {
		t.Fatalf("rules text failed (%d): %s", code, stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{"ID", "SEVERITY", "CATEGORY", "DESCRIPTION", "AEG001", "high", "auth", "AEG005", "medium", "dos"} {
		if !strings.Contains(out, want) {
			t.Errorf("rules text output missing %q:\n%s", want, out)
		}
	}

	stdout.Reset()
	stderr.Reset()
	code = runWithRules([]string{"rules", "-format", "json"}, &stdout, &stderr, sampleTestRules())
	if code != 0 {
		t.Fatalf("rules json failed (%d): %s", code, stderr.String())
	}
	var decoded []analyzer.RuleMetadata
	if err := json.Unmarshal(stdout.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid rules JSON: %v", err)
	}
	if len(decoded) != 2 || decoded[0].ID != "AEG001" || decoded[1].ID != "AEG005" {
		t.Fatalf("unexpected decoded rules: %+v", decoded)
	}
}

func TestRunScanFailOnThresholds(t *testing.T) {
	tmp := t.TempDir()
	target := writeSampleGno(t, tmp)
	testRules := sampleTestRules() // produces high (AEG001) and medium (AEG005)

	cases := []struct {
		name     string
		args     []string
		wantCode int
	}{
		{
			name:     "default fail-on high triggers exit 1",
			args:     []string{"scan", target},
			wantCode: 1,
		},
		{
			name:     "fail-on critical passes when max is high",
			args:     []string{"scan", "-fail-on", "critical", target},
			wantCode: 0,
		},
		{
			name:     "fail-on none never fails",
			args:     []string{"scan", "-fail-on", "none", target},
			wantCode: 0,
		},
		{
			name:     "min-severity critical filters all findings so fail-on high passes",
			args:     []string{"scan", "-min-severity", "critical", "-fail-on", "high", target},
			wantCode: 0,
		},
		{
			name:     "fail-on medium triggers exit 1",
			args:     []string{"scan", "-fail-on", "medium", target},
			wantCode: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			got := runWithRules(tc.args, &stdout, &stderr, testRules)
			if got != tc.wantCode {
				t.Fatalf("args %v: expected exit %d, got %d (stderr: %s)", tc.args, tc.wantCode, got, stderr.String())
			}
		})
	}
}

func TestRunScanSARIF(t *testing.T) {
	tmp := t.TempDir()
	target := writeSampleGno(t, tmp)

	var stdout, stderr bytes.Buffer
	code := runWithRules([]string{"scan", "-format", "sarif", "-fail-on", "none", target}, &stdout, &stderr, sampleTestRules())
	if code != 0 {
		t.Fatalf("scan sarif failed (%d): %s", code, stderr.String())
	}

	var parsed struct {
		Schema  string `json:"$schema"`
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID string `json:"ruleId"`
				Level  string `json:"level"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid SARIF JSON: %v\noutput:\n%s", err, stdout.String())
	}
	if parsed.Version != "2.1.0" || parsed.Schema != "https://json.schemastore.org/sarif-2.1.0.json" {
		t.Fatalf("unexpected SARIF header: version=%q schema=%q", parsed.Version, parsed.Schema)
	}
	if len(parsed.Runs) != 1 || parsed.Runs[0].Tool.Driver.Name != "aegis" {
		t.Fatalf("unexpected SARIF runs: %+v", parsed.Runs)
	}
	if len(parsed.Runs[0].Results) != 2 {
		t.Fatalf("expected 2 SARIF results, got %d", len(parsed.Runs[0].Results))
	}
	if parsed.Runs[0].Results[0].Level != "error" || parsed.Runs[0].Results[1].Level != "warning" {
		t.Fatalf("unexpected SARIF levels: %+v", parsed.Runs[0].Results)
	}
}

func TestRunScanWithConfig(t *testing.T) {
	tmp := t.TempDir()
	target := writeSampleGno(t, tmp)
	cfgPath := filepath.Join(tmp, "custom.toml")
	cfgData := "disabled_rules = [\"AEG001\"]\nmin_severity = \"medium\"\n"
	if err := os.WriteFile(cfgPath, []byte(cfgData), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	var stdout, stderr bytes.Buffer
	// With AEG001 (high) disabled, only AEG005 (medium) remains, so -fail-on high exits 0.
	code := runWithRules([]string{"scan", "-config", cfgPath, "-format", "json", "-fail-on", "high", target}, &stdout, &stderr, sampleTestRules())
	if code != 0 {
		t.Fatalf("expected exit 0 after disabling AEG001, got %d (stderr: %s)", code, stderr.String())
	}
	var res analyzer.Result
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if len(res.Findings) != 1 || res.Findings[0].RuleID != "AEG005" {
		t.Fatalf("expected only AEG005, got %+v", res.Findings)
	}
}

func TestRunScanLocalDefaultEngine(t *testing.T) {
	tmp := t.TempDir()
	target := writeSampleGno(t, tmp)

	var stdout, stderr bytes.Buffer
	code := run([]string{"scan", "-fail-on", "none", target}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit 0 with -fail-on none, got %d (stderr: %s)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "files scanned") {
		t.Errorf("expected summary in stdout, got:\n%s", stdout.String())
	}
}

func TestExampleConfigParses(t *testing.T) {
	cfg, err := config.Load(filepath.Join("..", "..", ".aegis.example.toml"))
	if err != nil {
		t.Fatalf("load .aegis.example.toml: %v", err)
	}
	if cfg.MinSeverity != analyzer.SeverityInfo {
		t.Errorf("expected min_severity info, got %q", cfg.MinSeverity)
	}
	if cfg.RPCURL != "https://rpc.onyx.testnets.gno.land:443" {
		t.Errorf("unexpected rpc_url %q", cfg.RPCURL)
	}
}

func TestResolveServeAddrAndTailscale(t *testing.T) {
	got, err := resolveServeAddr(defaultServeAddr, false, func() (string, error) {
		return "", errors.New("should not be called")
	})
	if err != nil || got != "127.0.0.1:47310" {
		t.Fatalf("expected 127.0.0.1:47310, got %q (err=%v)", got, err)
	}

	got, err = resolveServeAddr(defaultServeAddr, true, func() (string, error) {
		return "100.88.12.34", nil
	})
	if err != nil || got != "100.88.12.34:47310" {
		t.Fatalf("expected 100.88.12.34:47310, got %q (err=%v)", got, err)
	}

	if !isTailscaleIPv4(net.ParseIP("100.64.0.1")) || !isTailscaleIPv4(net.ParseIP("100.127.255.254")) {
		t.Fatalf("expected CGNAT Tailscale IPs to match")
	}
	if isTailscaleIPv4(net.ParseIP("100.63.255.255")) || isTailscaleIPv4(net.ParseIP("192.168.1.1")) {
		t.Fatalf("expected non-Tailscale IPs to be rejected")
	}
}

func TestRunScanScore(t *testing.T) {
	tmp := t.TempDir()
	target := writeSampleGno(t, tmp)
	testRules := sampleTestRules()

	eng := analyzer.NewEngine(testRules)
	expectedRes, err := eng.AnalyzePath(target, analyzer.Options{})
	if err != nil {
		t.Fatalf("analyze path: %v", err)
	}
	wantScore := attest.ComputeScore(expectedRes)
	wantLine := fmt.Sprintf(
		"Score: %d/100 (Grade %s) [critical: %d, high: %d, medium: %d, low: %d, info: %d]",
		wantScore.Score, wantScore.Grade,
		wantScore.Critical, wantScore.High, wantScore.Medium, wantScore.Low, wantScore.Info,
	)

	var stdout, stderr bytes.Buffer
	code := runWithRules([]string{"scan", "-score", "-fail-on", "none", target}, &stdout, &stderr, testRules)
	if code != 0 {
		t.Fatalf("scan -score failed (%d): %s", code, stderr.String())
	}
	out := stdout.String()
	if !strings.Contains(out, "Summary:") {
		t.Errorf("expected Summary line in output:\n%s", out)
	}
	if !strings.Contains(out, wantLine) {
		t.Errorf("expected score line %q in output:\n%s", wantLine, out)
	}

	// -score should not corrupt JSON output.
	stdout.Reset()
	stderr.Reset()
	code = runWithRules([]string{"scan", "-score", "-format", "json", "-fail-on", "none", target}, &stdout, &stderr, testRules)
	if code != 0 {
		t.Fatalf("scan -score -format json failed (%d): %s", code, stderr.String())
	}
	var decoded analyzer.Result
	if err := json.Unmarshal(stdout.Bytes(), &decoded); err != nil {
		t.Fatalf("expected valid JSON when -score is passed with -format json: %v\n%s", err, stdout.String())
	}
}

func TestRunAttestFormats(t *testing.T) {
	tmp := t.TempDir()
	target := writeSampleGno(t, tmp)
	testRules := sampleTestRules()

	t.Run("text", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runWithRules([]string{
			"attest",
			"-realm-path", "gno.land/r/demo/vault",
			"-key", "mykey",
			"-format", "text",
			target,
		}, &stdout, &stderr, testRules)
		if code != 0 {
			t.Fatalf("attest text failed (%d): %s", code, stderr.String())
		}
		out := stdout.String()
		for _, want := range []string{"Realm:", "gno.land/r/demo/vault", "Source Hash:", "Score:", "(Grade ", "Files:"} {
			if !strings.Contains(out, want) {
				t.Errorf("attest text output missing %q:\n%s", want, out)
			}
		}
	})

	t.Run("json", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runWithRules([]string{
			"attest",
			"-realm-path", "gno.land/r/demo/vault",
			"-registry", attest.DefaultRegistryPath,
			"-key", "mykey",
			"-format", "json",
			target,
		}, &stdout, &stderr, testRules)
		if code != 0 {
			t.Fatalf("attest json failed (%d): %s", code, stderr.String())
		}

		var raw map[string]json.RawMessage
		if err := json.Unmarshal(stdout.Bytes(), &raw); err != nil {
			t.Fatalf("invalid attest JSON: %v\n%s", err, stdout.String())
		}
		for _, key := range []string{"attestation", "gnokey_cmd", "adena_payload"} {
			if _, ok := raw[key]; !ok {
				t.Errorf("attest json missing top-level key %q:\n%s", key, stdout.String())
			}
		}

		var decoded attestJSONOutput
		if err := json.Unmarshal(stdout.Bytes(), &decoded); err != nil {
			t.Fatalf("decode attestJSONOutput: %v", err)
		}
		if decoded.Attestation.RealmPath != "gno.land/r/demo/vault" {
			t.Errorf("unexpected realm_path: %q", decoded.Attestation.RealmPath)
		}
		if decoded.Attestation.FilesScanned != 1 {
			t.Errorf("expected 1 file scanned, got %d", decoded.Attestation.FilesScanned)
		}
		if decoded.Attestation.AegisVersion == "" {
			t.Errorf("expected non-empty aegis_version")
		}
	})

	t.Run("adena", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runWithRules([]string{
			"attest",
			"-realm-path", "gno.land/r/demo/vault",
			"-format", "adena",
			target,
		}, &stdout, &stderr, testRules)
		if code != 0 {
			t.Fatalf("attest adena failed (%d): %s", code, stderr.String())
		}

		var payload attest.AdenaPayload
		if err := json.Unmarshal(stdout.Bytes(), &payload); err != nil {
			t.Fatalf("invalid adena payload JSON: %v\n%s", err, stdout.String())
		}
	})

	t.Run("missing realm-path errors on non-inferable path", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runWithRules([]string{"attest", target}, &stdout, &stderr, testRules)
		if code != 2 {
			t.Fatalf("expected exit 2 when -realm-path cannot be inferred, got %d (stderr: %s)", code, stderr.String())
		}
		if !strings.Contains(stderr.String(), "-realm-path") {
			t.Errorf("expected -realm-path hint in stderr, got %q", stderr.String())
		}
	})

	t.Run("infers realm-path from gno.mod", func(t *testing.T) {
		dir := t.TempDir()
		writeSampleGno(t, dir)
		modContent := "module gno.land/r/demo/inferred\n\ngno 0.9\n"
		if err := os.WriteFile(filepath.Join(dir, "gno.mod"), []byte(modContent), 0644); err != nil {
			t.Fatalf("write gno.mod: %v", err)
		}

		var stdout, stderr bytes.Buffer
		code := runWithRules([]string{"attest", "-format", "json", dir}, &stdout, &stderr, testRules)
		if code != 0 {
			t.Fatalf("attest with gno.mod failed (%d): %s", code, stderr.String())
		}
		var decoded attestJSONOutput
		if err := json.Unmarshal(stdout.Bytes(), &decoded); err != nil {
			t.Fatalf("decode attestJSONOutput: %v", err)
		}
		if decoded.Attestation.RealmPath != "gno.land/r/demo/inferred" {
			t.Errorf("expected inferred realm_path gno.land/r/demo/inferred, got %q", decoded.Attestation.RealmPath)
		}
	})

	t.Run("invalid format exits 2", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runWithRules([]string{"attest", "-realm-path", "gno.land/r/demo/vault", "-format", "yaml", target}, &stdout, &stderr, testRules)
		if code != 2 {
			t.Fatalf("expected exit 2 for invalid format, got %d", code)
		}
	})
}

func TestServeHelpIncludesRPCFlag(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"serve", "-h"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("serve -h failed with exit %d", code)
	}
	help := stderr.String()
	for _, flagName := range []string{"-rpc", "-tailscale", "-addr", "-workspace"} {
		if !strings.Contains(help, flagName) {
			t.Errorf("serve help missing %s:\n%s", flagName, help)
		}
	}
}

func TestServeSystemdIncludesWorkspaceFlag(t *testing.T) {
	ws := t.TempDir()
	var stdout, stderr bytes.Buffer
	code := run([]string{"serve", "-systemd", "-workspace", ws}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("serve -systemd -workspace failed with exit %d: %s", code, stderr.String())
	}
	out := stdout.String()
	want := "-workspace " + ws
	if !strings.Contains(out, want) {
		t.Errorf("systemd unit missing %q:\n%s", want, out)
	}

	// Without -workspace, unit output should not include -workspace.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"serve", "-systemd"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("serve -systemd failed with exit %d: %s", code, stderr.String())
	}
	if strings.Contains(stdout.String(), "-workspace") {
		t.Errorf("systemd unit unexpectedly contained -workspace:\n%s", stdout.String())
	}
}

func TestServeInvalidWorkspaceFails(t *testing.T) {
	t.Run("nonexistent directory", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"serve", "-workspace", filepath.Join(t.TempDir(), "missing")}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("expected exit 1 for missing workspace, got %d (stderr: %s)", code, stderr.String())
		}
		if !strings.Contains(stderr.String(), "-workspace") {
			t.Errorf("expected -workspace error in stderr, got %q", stderr.String())
		}
	})

	t.Run("regular file instead of directory", func(t *testing.T) {
		tmp := t.TempDir()
		f := writeSampleGno(t, tmp)
		var stdout, stderr bytes.Buffer
		code := run([]string{"serve", "-workspace", f}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("expected exit 1 for file workspace, got %d (stderr: %s)", code, stderr.String())
		}
		if !strings.Contains(stderr.String(), "not a directory") {
			t.Errorf("expected 'not a directory' in stderr, got %q", stderr.String())
		}
	})
}

func TestFuzzHelpAndValidation(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"fuzz", "-h"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("fuzz -h failed with exit %d (stderr: %s)", code, stderr.String())
	}
	help := stderr.String()
	for _, flagName := range []string{"-max-cases", "-gno-bin", "-format"} {
		if !strings.Contains(help, flagName) {
			t.Errorf("fuzz help missing %s:\n%s", flagName, help)
		}
	}

	stdout.Reset()
	stderr.Reset()
	code = run([]string{"fuzz", "-format", "yaml"}, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("expected exit 2 for invalid fuzz format, got %d", code)
	}

	stdout.Reset()
	stderr.Reset()
	code = run([]string{"fuzz", "-max-cases", "0"}, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("expected exit 2 for -max-cases 0, got %d", code)
	}
}

func TestMCPHelpAndUsage(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"mcp", "-h"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("mcp -h failed with exit %d (stderr: %s)", code, stderr.String())
	}
	help := stderr.String()
	for _, flagName := range []string{"-config", "-rpc"} {
		if !strings.Contains(help, flagName) {
			t.Errorf("mcp help missing %s:\n%s", flagName, help)
		}
	}

	stdout.Reset()
	stderr.Reset()
	code = run([]string{"help"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("help failed with exit %d", code)
	}
	usage := stdout.String()
	for _, cmd := range []string{"fuzz", "mcp"} {
		if !strings.Contains(usage, cmd) {
			t.Errorf("usage missing %q:\n%s", cmd, usage)
		}
	}
}
