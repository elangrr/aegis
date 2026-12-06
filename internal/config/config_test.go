package config

import (
	"testing"

	"github.com/elangrr/gnolint/internal/analyzer"
)

func TestParseConfig(t *testing.T) {
	raw := `
# gnolint config
min_severity = "medium"
disabled_rules = ["GNO004", "GNO011"]
exclude = [
  "*_filetest.gno",
  "testdata"
]
include_tests = true
rpc_url = "https://rpc.gno.land:443"

[severity_overrides]
GNO009 = "high"
`
	cfg, err := Parse(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.MinSeverity != analyzer.SeverityMedium {
		t.Fatalf("expected medium, got %s", cfg.MinSeverity)
	}
	if !cfg.IsRuleDisabled("GNO004") || !cfg.IsRuleDisabled("gno011") {
		t.Fatalf("expected GNO004 and GNO011 disabled")
	}
	if !cfg.IncludeTests {
		t.Fatalf("expected include_tests true")
	}
	if got := cfg.EffectiveSeverity("GNO009", analyzer.SeverityMedium); got != analyzer.SeverityHigh {
		t.Fatalf("expected override high, got %s", got)
	}
	if !cfg.IsExcluded("pkg/testdata/foo.gno") || !cfg.IsExcluded("foo_filetest.gno") {
		t.Fatalf("expected exclusions to match")
	}
}
