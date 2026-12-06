package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/elangrr/aegis/internal/analyzer"
)

func sampleData() (*analyzer.Result, []analyzer.RuleMetadata) {
	rules := []analyzer.RuleMetadata{
		{
			ID:          "AEG001",
			Title:       "Missing caller authorization",
			Category:    "auth",
			Severity:    analyzer.SeverityCritical,
			Description: "Exported state-mutating function does not check caller identity.",
			Suggestion:  "Check runtime.PreviousRealm().Address() against an admin address.",
		},
		{
			ID:          "AEG005",
			Title:       "Unbounded loop",
			Category:    "dos",
			Severity:    analyzer.SeverityMedium,
			Description: "Loop iterates over unbounded storage collection.",
			Suggestion:  "Paginate iteration with offset and limit parameters.",
		},
		{
			ID:          "AEG012",
			Title:       "Unused return value",
			Category:    "safety",
			Severity:    analyzer.SeverityLow,
			Description: "Error return value is ignored.",
			Suggestion:  "Inspect and handle the returned error.",
		},
	}

	res := &analyzer.Result{
		Target:       "r/demo/vault",
		FilesScanned: 2,
		Findings: []analyzer.Finding{
			{
				RuleID:     "AEG005",
				Title:      "Unbounded loop",
				Category:   "dos",
				Severity:   analyzer.SeverityMedium,
				File:       "r/demo/vault/vault.gno",
				Line:       42,
				Column:     2,
				EndLine:    45,
				Message:    "Loop over balances has no upper bound.",
				Suggestion: "Paginate iteration with offset and limit parameters.",
				Snippet:    "for _, bal := range balances {",
			},
			{
				RuleID:     "AEG001",
				Title:      "Missing caller authorization",
				Category:   "auth",
				Severity:   analyzer.SeverityCritical,
				File:       "r/demo/vault/admin.gno",
				Line:       15,
				Column:     1,
				EndLine:    20,
				Message:    "SetAdmin mutates state without verifying the caller.",
				Suggestion: "Check runtime.PreviousRealm().Address() against an admin address.",
				Snippet:    "func SetAdmin(next std.Address) {",
			},
			{
				RuleID:     "AEG012",
				Title:      "Unused return value",
				Category:   "safety",
				Severity:   analyzer.SeverityLow,
				File:       "r/demo/vault/vault.gno",
				Line:       10,
				Column:     5,
				Message:    "Ignored error from transfer call.",
				Suggestion: "Inspect and handle the returned error.",
				Snippet:    "banker.SendCoins(from, to, amt)",
			},
		},
		ParseErrors: []analyzer.ParseError{
			{
				File:  "r/demo/vault/broken.gno",
				Error: "expected 'package', found 'EOF'",
			},
		},
	}
	return res, rules
}

func TestWriteText(t *testing.T) {
	res, rules := sampleData()
	var buf bytes.Buffer
	if err := Write(&buf, res, rules, FormatText); err != nil {
		t.Fatalf("Write(text) failed: %v", err)
	}
	out := buf.String()

	wantSubstrings := []string{
		"[CRITICAL] AEG001 r/demo/vault/admin.gno:15:1",
		"SetAdmin mutates state without verifying the caller.",
		"| func SetAdmin(next std.Address) {",
		"fix: Check runtime.PreviousRealm().Address() against an admin address.",
		"[LOW] AEG012 r/demo/vault/vault.gno:10:5",
		"[MEDIUM] AEG005 r/demo/vault/vault.gno:42:2",
		"Parse errors:",
		"r/demo/vault/broken.gno: expected 'package', found 'EOF'",
		"Summary: 3 findings (critical: 1, high: 0, medium: 1, low: 1, info: 0) across 2 files scanned, 1 parse errors",
	}
	for _, want := range wantSubstrings {
		if !strings.Contains(out, want) {
			t.Errorf("text report missing %q\nfull output:\n%s", want, out)
		}
	}

	// Verify file grouping and line ordering inside vault.gno (line 10 before line 42).
	idx10 := strings.Index(out, "vault.gno:10:5")
	idx42 := strings.Index(out, "vault.gno:42:2")
	if idx10 < 0 || idx42 < 0 || idx10 >= idx42 {
		t.Errorf("expected line 10 before line 42 in text output:\n%s", out)
	}
}

func TestWriteTextEmpty(t *testing.T) {
	res := &analyzer.Result{
		Target:       "r/demo/clean",
		FilesScanned: 3,
		Findings:     []analyzer.Finding{},
	}
	var buf bytes.Buffer
	if err := Write(&buf, res, nil, FormatText); err != nil {
		t.Fatalf("Write(text) failed: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "No issues found.") {
		t.Errorf("expected empty message, got:\n%s", out)
	}
	if !strings.Contains(out, "Summary: 0 findings (critical: 0, high: 0, medium: 0, low: 0, info: 0) across 3 files scanned") {
		t.Errorf("unexpected summary line:\n%s", out)
	}
}

func TestWriteJSON(t *testing.T) {
	res, rules := sampleData()
	var buf bytes.Buffer
	if err := Write(&buf, res, rules, FormatJSON); err != nil {
		t.Fatalf("Write(json) failed: %v", err)
	}
	raw := buf.String()
	if !strings.Contains(raw, "\n  \"target\":") {
		t.Errorf("expected pretty-printed JSON, got:\n%s", raw)
	}

	var decoded analyzer.Result
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}
	if decoded.Target != res.Target || decoded.FilesScanned != res.FilesScanned {
		t.Errorf("decoded metadata mismatch: got %+v", decoded)
	}
	if len(decoded.Findings) != len(res.Findings) {
		t.Errorf("expected %d findings, got %d", len(res.Findings), len(decoded.Findings))
	}
	if len(decoded.ParseErrors) != 1 {
		t.Errorf("expected 1 parse error, got %d", len(decoded.ParseErrors))
	}
}

func TestWriteSARIF(t *testing.T) {
	rules := []analyzer.RuleMetadata{
		{ID: "AEG001", Title: "Crit", Category: "auth", Severity: analyzer.SeverityCritical, Description: "d1", Suggestion: "s1"},
		{ID: "AEG002", Title: "High", Category: "auth", Severity: analyzer.SeverityHigh, Description: "d2", Suggestion: "s2"},
		{ID: "AEG003", Title: "Med", Category: "dos", Severity: analyzer.SeverityMedium, Description: "d3", Suggestion: "s3"},
		{ID: "AEG004", Title: "Low", Category: "safety", Severity: analyzer.SeverityLow, Description: "d4", Suggestion: "s4"},
		{ID: "AEG005", Title: "Info", Category: "safety", Severity: analyzer.SeverityInfo, Description: "d5", Suggestion: "s5"},
	}
	res := &analyzer.Result{
		Target:       "r/demo/app",
		FilesScanned: 1,
		Findings: []analyzer.Finding{
			{RuleID: "AEG001", Severity: analyzer.SeverityCritical, File: "r/demo/app/a.gno", Line: 1, Column: 2, Message: "m1"},
			{RuleID: "AEG002", Severity: analyzer.SeverityHigh, File: "r/demo/app/a.gno", Line: 2, Column: 3, Message: "m2"},
			{RuleID: "AEG003", Severity: analyzer.SeverityMedium, File: "r/demo/app/a.gno", Line: 3, Column: 4, Message: "m3"},
			{RuleID: "AEG004", Severity: analyzer.SeverityLow, File: "r/demo/app/a.gno", Line: 4, Column: 5, Message: "m4"},
			{RuleID: "AEG005", Severity: analyzer.SeverityInfo, File: "r/demo/app/a.gno", Line: 5, Column: 6, Message: "m5"},
		},
	}

	var buf bytes.Buffer
	if err := Write(&buf, res, rules, FormatSARIF); err != nil {
		t.Fatalf("Write(sarif) failed: %v", err)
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
				RuleID  string `json:"ruleId"`
				Level   string `json:"level"`
				Message struct {
					Text string `json:"text"`
				} `json:"message"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region struct {
							StartLine   int `json:"startLine"`
							StartColumn int `json:"startColumn"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}

	if parsed.Schema != "https://json.schemastore.org/sarif-2.1.0.json" {
		t.Errorf("unexpected $schema: %q", parsed.Schema)
	}
	if parsed.Version != "2.1.0" {
		t.Errorf("unexpected version: %q", parsed.Version)
	}
	if len(parsed.Runs) != 1 {
		t.Fatalf("expected 1 run, got %d", len(parsed.Runs))
	}
	run := parsed.Runs[0]
	if run.Tool.Driver.Name != "aegis" {
		t.Errorf("expected driver name aegis, got %q", run.Tool.Driver.Name)
	}
	if len(run.Tool.Driver.Rules) != 5 {
		t.Errorf("expected 5 driver rules, got %d", len(run.Tool.Driver.Rules))
	}
	if len(run.Results) != 5 {
		t.Fatalf("expected 5 results, got %d", len(run.Results))
	}

	wantLevels := []string{"error", "error", "warning", "note", "note"}
	for i, wantLevel := range wantLevels {
		got := run.Results[i]
		if got.Level != wantLevel {
			t.Errorf("result[%d] (%s): expected level %q, got %q", i, got.RuleID, wantLevel, got.Level)
		}
		if len(got.Locations) != 1 {
			t.Fatalf("result[%d]: expected 1 location, got %d", i, len(got.Locations))
		}
		loc := got.Locations[0].PhysicalLocation
		if loc.ArtifactLocation.URI != "r/demo/app/a.gno" {
			t.Errorf("result[%d]: unexpected uri %q", i, loc.ArtifactLocation.URI)
		}
		if loc.Region.StartLine != i+1 || loc.Region.StartColumn != i+2 {
			t.Errorf("result[%d]: unexpected region %+v", i, loc.Region)
		}
	}
}

func TestWriteUnsupportedFormat(t *testing.T) {
	var buf bytes.Buffer
	err := Write(&buf, &analyzer.Result{}, nil, Format("xml"))
	if err == nil {
		t.Fatal("expected error for unsupported format")
	}
}
