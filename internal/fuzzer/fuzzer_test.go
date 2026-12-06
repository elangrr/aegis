package fuzzer

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDiscoverTargets(t *testing.T) {
	dir := t.TempDir()

	mainGno := `package demo

type Config struct {
	Owner address
}

func init() {}

func Render(path string) string { return path }

func helper(x int) int { return x }

func (c *Config) Method(x int) {}

func Transfer(cur realm, to address, amount int64, memo string) {}

func SetFlags(a, b int, enabled bool, limit uint64) {}

func Ping() int { return 1 }

func UnsupportedSlice(data []byte) {}

func UnsupportedStruct(cfg Config) {}

func MisplacedRealm(x int, cur realm) {}
`
	testGno := `package demo

func ExportedInTest(x int) {}
`
	filetestGno := `package demo

func ExportedInFiletest(x int) {}
`

	if err := os.WriteFile(filepath.Join(dir, "demo.gno"), []byte(mainGno), 0o600); err != nil {
		t.Fatalf("write demo.gno: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "demo_test.gno"), []byte(testGno), 0o600); err != nil {
		t.Fatalf("write demo_test.gno: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "demo_filetest.gno"), []byte(filetestGno), 0o600); err != nil {
		t.Fatalf("write demo_filetest.gno: %v", err)
	}

	pkgName, targets, err := DiscoverTargets(dir)
	if err != nil {
		t.Fatalf("DiscoverTargets failed: %v", err)
	}
	if pkgName != "demo" {
		t.Fatalf("expected package demo, got %q", pkgName)
	}

	wantNames := []string{"Ping", "SetFlags", "Transfer"}
	if len(targets) != len(wantNames) {
		t.Fatalf("expected %d targets (%v), got %d: %+v", len(wantNames), wantNames, len(targets), targets)
	}

	for i, want := range wantNames {
		if targets[i].Name != want {
			t.Errorf("target[%d]: expected %q, got %q", i, want, targets[i].Name)
		}
	}

	// Ping: no realm, no params
	if targets[0].HasRealm || len(targets[0].Params) != 0 {
		t.Errorf("unexpected Ping signature: %+v", targets[0])
	}

	// SetFlags: no realm, 4 params (a int, b int, enabled bool, limit uint64)
	if targets[1].HasRealm || len(targets[1].Params) != 4 {
		t.Fatalf("unexpected SetFlags signature: %+v", targets[1])
	}
	if targets[1].Params[0].Type != "int" || targets[1].Params[1].Type != "int" ||
		targets[1].Params[2].Type != "bool" || targets[1].Params[3].Type != "uint64" {
		t.Errorf("unexpected SetFlags param types: %+v", targets[1].Params)
	}

	// Transfer: HasRealm true, 3 params (address, int64, string)
	if !targets[2].HasRealm || len(targets[2].Params) != 3 {
		t.Fatalf("unexpected Transfer signature: %+v", targets[2])
	}
	if targets[2].Params[0].Type != "address" || targets[2].Params[1].Type != "int64" || targets[2].Params[2].Type != "string" {
		t.Errorf("unexpected Transfer param types: %+v", targets[2].Params)
	}
}

func TestGenerateHarness(t *testing.T) {
	targets := []TargetFunc{
		{
			Name:     "Deposit",
			HasRealm: true,
			Params: []Param{
				{Name: "memo", Type: "string"},
				{Name: "amount", Type: "int64"},
				{Name: "nonce", Type: "uint64"},
				{Name: "to", Type: "address"},
				{Name: "flag", Type: "bool"},
			},
		},
		{
			Name:     "Count",
			HasRealm: false,
			Params:   nil,
		},
	}

	src := GenerateHarness("vault", targets, 0) // 0 should default to 8

	mustContain := []string{
		"package vault",
		`import "testing"`,
		"func TestAegisFuzz_Deposit_zero(cur realm, t *testing.T)",
		"testing.SetRealm(testing.NewUserRealm(address(",
		"revive(func()",
		"recover()",
		`t.Logf("PANIC: %v"`,
		"Deposit(cross(cur),",
		"-9223372036854775808",
		"9223372036854775807",
		"18446744073709551615",
		`"../escape"`,
		`"<script>alert(1)</script>"`,
		strings.Repeat("A", 256),
		"func TestAegisFuzz_Count_zero(t *testing.T)",
		"\tCount()\n",
	}
	for _, needle := range mustContain {
		if !strings.Contains(src, needle) {
			t.Errorf("generated harness missing expected snippet %q", needle)
		}
	}

	// Verify maxCases cap is respected.
	capped := GenerateHarness("vault", targets[:1], 3)
	count := strings.Count(capped, "func TestAegisFuzz_Deposit_")
	if count != 3 {
		t.Errorf("expected 3 generated tests with maxCases=3, got %d", count)
	}
}

func TestParseGnoTestOutput(t *testing.T) {
	raw := strings.Join([]string{
		"=== RUN   TestRegularSuite",
		"--- PASS: TestRegularSuite (0.01s)",
		"--- GAS:  999",
		"=== RUN   TestAegisFuzz_Count_zero",
		"--- PASS: TestAegisFuzz_Count_zero (0.00s)",
		"--- GAS:  12345",
		"=== RUN   TestAegisFuzz_Publish_zero",
		"    aegis_fuzz_test.gno:14: PANIC: aegis: realmPath must not be empty",
		"--- PASS: TestAegisFuzz_Publish_zero (0.00s)",
		"--- GAS:  54321",
		"=== RUN   TestAegisFuzz_My_Func_negOne",
		"    aegis_fuzz_test.gno:42: assertion failed",
		"--- FAIL: TestAegisFuzz_My_Func_negOne (0.02s)",
		"--- GAS:  77777",
		"FAIL",
	}, "\r\n")

	cases := parseGnoTestOutput(raw)
	if len(cases) != 3 {
		t.Fatalf("expected 3 parsed fuzz cases, got %d: %+v", len(cases), cases)
	}

	// Case 0: clean pass
	if cases[0].Function != "Count" || cases[0].CaseName != "zero" || !cases[0].Passed || cases[0].Panicked || cases[0].Gas != 12345 {
		t.Errorf("unexpected case[0]: %+v", cases[0])
	}

	// Case 1: recovered panic
	if cases[1].Function != "Publish" || cases[1].CaseName != "zero" || cases[1].Passed || !cases[1].Panicked || cases[1].Gas != 54321 {
		t.Errorf("unexpected case[1]: %+v", cases[1])
	}
	if !strings.Contains(cases[1].Output, "realmPath must not be empty") {
		t.Errorf("expected panic output message, got %q", cases[1].Output)
	}

	// Case 2: test failure with underscore in function name
	if cases[2].Function != "My_Func" || cases[2].CaseName != "negOne" || cases[2].Passed || cases[2].Panicked || cases[2].Gas != 77777 {
		t.Errorf("unexpected case[2]: %+v", cases[2])
	}
}

func TestRunMissingGnoBinary(t *testing.T) {
	dir := t.TempDir()
	src := `package sample

func Echo(s string) string { return s }
`
	if err := os.WriteFile(filepath.Join(dir, "sample.gno"), []byte(src), 0o600); err != nil {
		t.Fatalf("write sample.gno: %v", err)
	}

	rep, err := Run(context.Background(), dir, Options{
		GnoBin: "nonexistent-gno-binary-for-aegis-test",
	})
	if err != nil {
		t.Fatalf("expected nil error when gno is missing, got %v", err)
	}
	if rep.GnoAvailable {
		t.Errorf("expected GnoAvailable == false")
	}
	if rep.TargetsFound != 1 {
		t.Errorf("expected TargetsFound == 1, got %d", rep.TargetsFound)
	}
	if rep.Error == "" {
		t.Errorf("expected descriptive Error when gno is missing")
	}
}

func TestRunEndToEndAegisRealm(t *testing.T) {
	if _, err := resolveGnoBin(""); err != nil {
		t.Skip("gno CLI not installed; skipping end-to-end VM fuzz test")
	}

	realmDir := filepath.Join("..", "..", "realm", "r", "fluxen", "aegis")
	if _, err := os.Stat(realmDir); err != nil {
		t.Skipf("aegis realm dir not found at %s: %v", realmDir, err)
	}

	// Snapshot targetDir entries before Run to verify it is never modified.
	beforeEntries, err := os.ReadDir(realmDir)
	if err != nil {
		t.Fatalf("readdir before: %v", err)
	}

	rep, err := Run(context.Background(), realmDir, Options{MaxCases: 6})
	if err != nil {
		t.Fatalf("Run returned error: %v", err)
	}

	afterEntries, err := os.ReadDir(realmDir)
	if err != nil {
		t.Fatalf("readdir after: %v", err)
	}
	if len(beforeEntries) != len(afterEntries) {
		t.Fatalf("targetDir was modified during fuzzing: before=%d after=%d", len(beforeEntries), len(afterEntries))
	}

	if !rep.GnoAvailable {
		t.Fatalf("expected GnoAvailable == true")
	}
	if rep.Error != "" {
		t.Fatalf("unexpected fuzz run error: %s\nraw output:\n%s", rep.Error, rep.RawOutput)
	}
	if rep.TargetsFound < 5 {
		t.Errorf("expected at least 5 targets in aegis realm (Count, Dispute, Endorse, GetLatest, HistoryCount, Publish), got %d", rep.TargetsFound)
	}
	if rep.CasesRun == 0 {
		t.Fatalf("expected CasesRun > 0\nraw output:\n%s", rep.RawOutput)
	}
	if rep.Passed == 0 {
		t.Errorf("expected at least 1 passing case (e.g. Count/HistoryCount/GetLatest), got 0")
	}
	if rep.Panicked == 0 {
		t.Errorf("expected at least 1 panicked case on adversarial inputs to Publish/Endorse/Dispute, got 0")
	}

	hasGas := false
	hasInput := false
	for _, c := range rep.Cases {
		if c.Gas > 0 {
			hasGas = true
		}
		if c.Input != "" {
			hasInput = true
		}
	}
	if !hasGas {
		t.Errorf("expected parsed GAS > 0 on at least one case")
	}
	if !hasInput {
		t.Errorf("expected Input metadata populated on at least one case")
	}
}
