package config

import (
	"testing"

	"github.com/elangrr/aegis/internal/analyzer"
)

func TestParseConfig(t *testing.T) {
	raw := `
# aegis config
min_severity = "medium"
disabled_rules = ["AEG004", "AEG011"]
exclude = [
  "*_filetest.gno",
  "testdata"
]
include_tests = true
rpc_url = "https://rpc.gno.land:443"

[severity_overrides]
AEG009 = "high"
`
	cfg, err := Parse(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.MinSeverity != analyzer.SeverityMedium {
		t.Fatalf("expected medium, got %s", cfg.MinSeverity)
	}
	if !cfg.IsRuleDisabled("AEG004") || !cfg.IsRuleDisabled("aeg011") {
		t.Fatalf("expected AEG004 and AEG011 disabled")
	}
	if !cfg.IncludeTests {
		t.Fatalf("expected include_tests true")
	}
	if got := cfg.EffectiveSeverity("AEG009", analyzer.SeverityMedium); got != analyzer.SeverityHigh {
		t.Fatalf("expected override high, got %s", got)
	}
	if !cfg.IsExcluded("pkg/testdata/foo.gno") || !cfg.IsExcluded("foo_filetest.gno") {
		t.Fatalf("expected exclusions to match")
	}
}
