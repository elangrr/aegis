package fuzzer

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	defaultMaxCases   = 8
	defaultRunTimeout = 30 * time.Second
	defaultFuzzCaller = "g1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf5"
	fuzzTestPrefix    = "TestAegisFuzz_"
)

// Options configures a dynamic Gno VM fuzz run.
type Options struct {
	GnoBin   string // defaults to "gno" (or $HOME/go/bin/gno if found)
	GnoRoot  string // optional GNOROOT override
	MaxCases int    // max generated adversarial cases per function (default 8)
}

// CaseResult records one executed adversarial fuzz case in the Gno VM.
type CaseResult struct {
	Function string `json:"function"`
	CaseName string `json:"case_name"`
	Input    string `json:"input"`
	Passed   bool   `json:"passed"`
	Panicked bool   `json:"panicked"`
	Gas      int64  `json:"gas,omitempty"`
	Output   string `json:"output,omitempty"`
}

// Report summarizes a dynamic Gno VM fuzz run.
type Report struct {
	TargetDir    string       `json:"target_dir"`
	GnoAvailable bool         `json:"gno_available"`
	TargetsFound int          `json:"targets_found"`
	CasesRun     int          `json:"cases_run"`
	Passed       int          `json:"passed"`
	Panicked     int          `json:"panicked"`
	Cases        []CaseResult `json:"cases"`
	RawOutput    string       `json:"raw_output,omitempty"`
	Error        string       `json:"error,omitempty"`
}

// Param describes a fuzzable primitive parameter of a Gno function.
type Param struct {
	Name string
	Type string
}

// TargetFunc describes an exported top-level Gno function eligible for fuzzing.
type TargetFunc struct {
	Name       string
	HasRealm   bool
	Params     []Param
	SourceFile string
}

type generatedCase struct {
	TestName string
	FuncName string
	CaseName string
	ArgsExpr string
	Input    string
}

var supportedPrimitiveTypes = map[string]bool{
	"int":     true,
	"int64":   true,
	"uint64":  true,
	"string":  true,
	"bool":    true,
	"address": true,
}

// DiscoverTargets parses all non-test .gno files in targetDir and returns the
// package name along with all exported top-level functions whose parameters are
// fuzzable primitives (optional leading `cur realm` plus int, int64, uint64,
// string, bool, address). Render and init are skipped.
func DiscoverTargets(targetDir string) (string, []TargetFunc, error) {
	entries, err := os.ReadDir(targetDir)
	if err != nil {
		return "", nil, fmt.Errorf("read target dir %s: %w", targetDir, err)
	}

	var gnoFiles []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".gno") {
			continue
		}
		if strings.HasSuffix(name, "_test.gno") || strings.HasSuffix(name, "_filetest.gno") {
			continue
		}
		gnoFiles = append(gnoFiles, name)
	}
	sort.Strings(gnoFiles)

	fset := token.NewFileSet()
	var pkgName string
	var targets []TargetFunc

	for _, name := range gnoFiles {
		fullPath := filepath.Join(targetDir, name)
		file, err := parser.ParseFile(fset, fullPath, nil, 0)
		if err != nil {
			return "", nil, fmt.Errorf("parse %s: %w", name, err)
		}
		if pkgName == "" && file.Name != nil {
			pkgName = file.Name.Name
		}

		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil {
				continue
			}
			fnName := fn.Name.Name
			if fnName == "Render" || fnName == "init" || !ast.IsExported(fnName) {
				continue
			}

			hasRealm, params, fuzzable := extractFuzzableParams(fn.Type.Params)
			if !fuzzable {
				continue
			}

			targets = append(targets, TargetFunc{
				Name:       fnName,
				HasRealm:   hasRealm,
				Params:     params,
				SourceFile: name,
			})
		}
	}

	sort.Slice(targets, func(i, j int) bool {
		return targets[i].Name < targets[j].Name
	})

	return pkgName, targets, nil
}

func extractFuzzableParams(fieldList *ast.FieldList) (bool, []Param, bool) {
	if fieldList == nil || len(fieldList.List) == 0 {
		return false, nil, true
	}

	var hasRealm bool
	var params []Param
	paramIdx := 0

	for _, field := range fieldList.List {
		ident, ok := field.Type.(*ast.Ident)
		if !ok {
			return false, nil, false
		}
		typeName := ident.Name

		names := field.Names
		count := len(names)
		if count == 0 {
			count = 1
		}

		for i := 0; i < count; i++ {
			pName := ""
			if i < len(names) {
				pName = names[i].Name
			}

			if paramIdx == 0 && typeName == "realm" {
				hasRealm = true
				paramIdx++
				continue
			}

			if !supportedPrimitiveTypes[typeName] {
				return false, nil, false
			}

			params = append(params, Param{
				Name: pName,
				Type: typeName,
			})
			paramIdx++
		}
	}

	return hasRealm, params, true
}

// GenerateHarness generates a standalone Gno test file (`aegis_fuzz_test.gno`)
// containing adversarial boundary test cases for each discovered TargetFunc.
func GenerateHarness(pkgName string, targets []TargetFunc, maxCases int) string {
	if pkgName == "" {
		pkgName = "main"
	}
	if maxCases <= 0 {
		maxCases = defaultMaxCases
	}

	var b strings.Builder
	b.WriteString("// Code generated by aegis fuzz; DO NOT EDIT.\n")
	fmt.Fprintf(&b, "package %s\n\n", pkgName)
	b.WriteString("import \"testing\"\n")

	for _, target := range targets {
		cases := buildTargetCases(target, maxCases)
		for _, tc := range cases {
			b.WriteString("\n")
			writeTestFunc(&b, target, tc)
		}
	}

	return b.String()
}

func writeTestFunc(b *strings.Builder, target TargetFunc, tc generatedCase) {
	if target.HasRealm {
		fmt.Fprintf(b, "func %s(cur realm, t *testing.T) {\n", tc.TestName)
		fmt.Fprintf(b, "\ttesting.SetRealm(testing.NewUserRealm(address(%q)))\n", defaultFuzzCaller)
		b.WriteString("\tr := revive(func() {\n")
		b.WriteString("\t\tdefer func() {\n")
		b.WriteString("\t\t\tif rec := recover(); rec != nil {\n")
		b.WriteString("\t\t\t\tt.Logf(\"PANIC: %v\", rec)\n")
		b.WriteString("\t\t\t}\n")
		b.WriteString("\t\t}()\n")
		if tc.ArgsExpr == "" {
			fmt.Fprintf(b, "\t\t%s(cross(cur))\n", target.Name)
		} else {
			fmt.Fprintf(b, "\t\t%s(cross(cur), %s)\n", target.Name, tc.ArgsExpr)
		}
		b.WriteString("\t})\n")
		b.WriteString("\tif r != nil {\n")
		b.WriteString("\t\tt.Logf(\"PANIC: %v\", r)\n")
		b.WriteString("\t}\n")
		b.WriteString("}\n")
		return
	}

	fmt.Fprintf(b, "func %s(t *testing.T) {\n", tc.TestName)
	b.WriteString("\tdefer func() {\n")
	b.WriteString("\t\tif r := recover(); r != nil {\n")
	b.WriteString("\t\t\tt.Logf(\"PANIC: %v\", r)\n")
	b.WriteString("\t\t}\n")
	b.WriteString("\t}()\n")
	fmt.Fprintf(b, "\t%s(%s)\n", target.Name, tc.ArgsExpr)
	b.WriteString("}\n")
}

type adversarialProfile struct {
	name    string
	intVal  string
	i64Val  string
	u64Val  string
	strVal  string
	boolVal string
	addrVal string
}

func adversarialProfiles() []adversarialProfile {
	longStr := strings.Repeat("A", 256)
	return []adversarialProfile{
		{
			name:    "zero",
			intVal:  "0",
			i64Val:  "int64(0)",
			u64Val:  "uint64(0)",
			strVal:  `""`,
			boolVal: "false",
			addrVal: `address("")`,
		},
		{
			name:    "negOne",
			intVal:  "-1",
			i64Val:  "int64(-1)",
			u64Val:  "uint64(18446744073709551615)",
			strVal:  `"-1"`,
			boolVal: "true",
			addrVal: fmt.Sprintf("address(%q)", defaultFuzzCaller),
		},
		{
			name:    "minInt",
			intVal:  "-9223372036854775808",
			i64Val:  "int64(-9223372036854775808)",
			u64Val:  "uint64(1)",
			strVal:  `"0"`,
			boolVal: "false",
			addrVal: `address("")`,
		},
		{
			name:    "maxInt",
			intVal:  "9223372036854775807",
			i64Val:  "int64(9223372036854775807)",
			u64Val:  "uint64(18446744073709551615)",
			strVal:  `"9223372036854775807"`,
			boolVal: "true",
			addrVal: fmt.Sprintf("address(%q)", defaultFuzzCaller),
		},
		{
			name:    "pathTraversal",
			intVal:  "1",
			i64Val:  "int64(1)",
			u64Val:  "uint64(1)",
			strVal:  `"../escape"`,
			boolVal: "true",
			addrVal: `address("../escape")`,
		},
		{
			name:    "xss",
			intVal:  "101",
			i64Val:  "int64(101)",
			u64Val:  "uint64(101)",
			strVal:  `"<script>alert(1)</script>"`,
			boolVal: "false",
			addrVal: `address("g1invalid")`,
		},
		{
			name:    "longString",
			intVal:  "256",
			i64Val:  "int64(256)",
			u64Val:  "uint64(256)",
			strVal:  strconv.Quote(longStr),
			boolVal: "true",
			addrVal: fmt.Sprintf("address(%q)", longStr),
		},
		{
			name:    "specialChars",
			intVal:  "-100",
			i64Val:  "int64(-100)",
			u64Val:  "uint64(0)",
			strVal:  strconv.Quote("   \t\n|\"\\"),
			boolVal: "false",
			addrVal: `address("   ")`,
		},
	}
}

func (p adversarialProfile) valueFor(typeName string) string {
	switch typeName {
	case "int":
		return p.intVal
	case "int64":
		return p.i64Val
	case "uint64":
		return p.u64Val
	case "string":
		return p.strVal
	case "bool":
		return p.boolVal
	case "address":
		return p.addrVal
	default:
		return "0"
	}
}

func buildTargetCases(target TargetFunc, maxCases int) []generatedCase {
	if maxCases <= 0 {
		maxCases = defaultMaxCases
	}

	if len(target.Params) == 0 {
		return []generatedCase{
			{
				TestName: fuzzTestPrefix + target.Name + "_zero",
				FuncName: target.Name,
				CaseName: "zero",
				ArgsExpr: "",
				Input:    "()",
			},
		}
	}

	profiles := adversarialProfiles()
	seen := make(map[string]bool, len(profiles))
	var cases []generatedCase

	for _, prof := range profiles {
		if len(cases) >= maxCases {
			break
		}
		args := make([]string, len(target.Params))
		inputParts := make([]string, len(target.Params))
		for i, param := range target.Params {
			val := prof.valueFor(param.Type)
			args[i] = val
			if len(val) > 40 {
				inputParts[i] = val[:37] + "..."
			} else {
				inputParts[i] = val
			}
		}
		argsExpr := strings.Join(args, ", ")
		if seen[argsExpr] {
			continue
		}
		seen[argsExpr] = true

		cases = append(cases, generatedCase{
			TestName: fuzzTestPrefix + target.Name + "_" + prof.name,
			FuncName: target.Name,
			CaseName: prof.name,
			ArgsExpr: argsExpr,
			Input:    "(" + strings.Join(inputParts, ", ") + ")",
		})
	}

	return cases
}

// Run discovers exported realm functions in targetDir, generates an isolated temporary
// adversarial *_test.gno harness, executes `gno test -v`, and returns a structured Report.
func Run(ctx context.Context, targetDir string, opts Options) (*Report, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	pkgName, targets, err := DiscoverTargets(targetDir)
	if err != nil {
		return nil, err
	}

	report := &Report{
		TargetDir:    targetDir,
		TargetsFound: len(targets),
		Cases:        []CaseResult{},
	}

	gnoBin, err := resolveGnoBin(opts.GnoBin)
	if err != nil {
		report.GnoAvailable = false
		report.Error = "gno CLI not found in PATH"
		return report, nil
	}
	report.GnoAvailable = true

	if len(targets) == 0 {
		return report, nil
	}

	maxCases := opts.MaxCases
	if maxCases <= 0 {
		maxCases = defaultMaxCases
	}

	tmpDir, err := os.MkdirTemp("", "aegis-fuzz-*")
	if err != nil {
		return nil, fmt.Errorf("create temp fuzz dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	if err := copyTargetFiles(targetDir, tmpDir); err != nil {
		return nil, fmt.Errorf("copy target files: %w", err)
	}

	harness := GenerateHarness(pkgName, targets, maxCases)
	harnessPath := filepath.Join(tmpDir, "aegis_fuzz_test.gno")
	if err := os.WriteFile(harnessPath, []byte(harness), 0o600); err != nil {
		return nil, fmt.Errorf("write fuzz harness: %w", err)
	}

	// Build lookup map for input metadata by test name.
	inputByTest := make(map[string]generatedCase)
	for _, target := range targets {
		for _, tc := range buildTargetCases(target, maxCases) {
			inputByTest[tc.TestName] = tc
		}
	}

	runCtx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(ctx, defaultRunTimeout)
		defer cancel()
	}

	cmd := exec.CommandContext(runCtx, gnoBin, "test", "-v", "-run", "TestAegisFuzz", ".")
	cmd.Dir = tmpDir
	cmd.Env = buildGnoEnv(opts.GnoRoot)

	rawBytes, runErr := cmd.CombinedOutput()
	report.RawOutput = string(rawBytes)

	cases := parseGnoTestOutput(report.RawOutput)
	for i := range cases {
		testName := fuzzTestPrefix + cases[i].Function + "_" + cases[i].CaseName
		if meta, ok := inputByTest[testName]; ok {
			cases[i].Function = meta.FuncName
			cases[i].CaseName = meta.CaseName
			cases[i].Input = meta.Input
		}
		if cases[i].Panicked {
			report.Panicked++
		} else if cases[i].Passed {
			report.Passed++
		}
	}
	report.Cases = cases
	report.CasesRun = len(cases)

	if runErr != nil {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			report.Error = "gno test timed out"
		} else {
			report.Error = runErr.Error()
		}
	}

	return report, nil
}

func resolveGnoBin(override string) (string, error) {
	if override != "" {
		return exec.LookPath(override)
	}
	if p, err := exec.LookPath("gno"); err == nil {
		return p, nil
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidate := filepath.Join(home, "go", "bin", "gno")
		if info, statErr := os.Stat(candidate); statErr == nil && !info.IsDir() {
			return candidate, nil
		}
	}
	return "", errors.New("gno binary not found")
}

func resolveGnoRoot(override string) string {
	if override != "" {
		return override
	}
	if envRoot := os.Getenv("GNOROOT"); envRoot != "" {
		return envRoot
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidate := filepath.Join(home, "src", "gno")
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			return candidate
		}
	}
	return ""
}

func buildGnoEnv(gnoRootOverride string) []string {
	env := os.Environ()
	gnoRoot := resolveGnoRoot(gnoRootOverride)
	if gnoRoot == "" {
		return env
	}
	filtered := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if strings.HasPrefix(kv, "GNOROOT=") {
			continue
		}
		filtered = append(filtered, kv)
	}
	return append(filtered, "GNOROOT="+gnoRoot)
}

func copyTargetFiles(srcDir, dstDir string) error {
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".gno") && name != "gnomod.toml" && name != "gno.mod" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(srcDir, name))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dstDir, name), data, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func parseGnoTestOutput(raw string) []CaseResult {
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")

	results := make([]CaseResult, 0)
	curIdx := -1

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}

		if rest, ok := strings.CutPrefix(trimmed, "=== RUN"); ok {
			testName := strings.TrimSpace(rest)
			if !strings.HasPrefix(testName, fuzzTestPrefix) {
				curIdx = -1
				continue
			}
			fnName, caseName := splitFuzzTestName(testName)
			results = append(results, CaseResult{
				Function: fnName,
				CaseName: caseName,
			})
			curIdx = len(results) - 1
			continue
		}

		if curIdx < 0 {
			continue
		}

		if rest, ok := strings.CutPrefix(trimmed, "--- PASS:"); ok {
			_ = rest
			if !results[curIdx].Panicked {
				results[curIdx].Passed = true
			}
			continue
		}

		if rest, ok := strings.CutPrefix(trimmed, "--- FAIL:"); ok {
			_ = rest
			results[curIdx].Passed = false
			continue
		}

		if rest, ok := strings.CutPrefix(trimmed, "--- GAS:"); ok {
			gasStr := strings.TrimSpace(rest)
			if gas, err := strconv.ParseInt(gasStr, 10, 64); err == nil {
				results[curIdx].Gas = gas
			}
			continue
		}

		if idx := strings.Index(trimmed, "PANIC:"); idx >= 0 {
			msg := strings.TrimSpace(trimmed[idx+len("PANIC:"):])
			results[curIdx].Panicked = true
			results[curIdx].Passed = false
			if results[curIdx].Output == "" {
				results[curIdx].Output = msg
			} else {
				results[curIdx].Output += "; " + msg
			}
			continue
		}

		if strings.HasPrefix(trimmed, "panic:") {
			msg := strings.TrimSpace(strings.TrimPrefix(trimmed, "panic:"))
			results[curIdx].Panicked = true
			results[curIdx].Passed = false
			if results[curIdx].Output == "" {
				results[curIdx].Output = msg
			} else {
				results[curIdx].Output += "; " + msg
			}
		}
	}

	return results
}

func splitFuzzTestName(testName string) (string, string) {
	body := strings.TrimPrefix(testName, fuzzTestPrefix)
	if idx := strings.LastIndex(body, "_"); idx > 0 && idx < len(body)-1 {
		return body[:idx], body[idx+1:]
	}
	return body, "default"
}
