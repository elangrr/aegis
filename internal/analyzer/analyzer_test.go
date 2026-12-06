package analyzer

import "testing"

type stubRule struct {
	id   string
	line int
}

func (s stubRule) Meta() RuleMetadata {
	return RuleMetadata{
		ID:       s.id,
		Title:    "stub",
		Category: "test",
		Severity: SeverityHigh,
	}
}

func (s stubRule) Check(ctx *FileContext) []Finding {
	return []Finding{{
		RuleID:   s.id,
		Title:    "stub",
		Severity: SeverityHigh,
		File:     ctx.Path,
		Line:     s.line,
		Message:  "hit",
	}}
}

func TestIgnoreComments(t *testing.T) {
	src := `package demo

func A() {
	//gnolint:ignore GNO001
	x := 1
	_ = x // gnolint:ignore GNO002 -- intentional
}
`
	eng := NewEngine([]Rule{
		stubRule{id: "GNO001", line: 5},
		stubRule{id: "GNO002", line: 6},
		stubRule{id: "GNO003", line: 5},
	})
	res := eng.AnalyzeSource("r/demo/a.gno", []byte(src), Options{})
	if len(res.Findings) != 1 || res.Findings[0].RuleID != "GNO003" {
		t.Fatalf("expected only GNO003 to remain, got %+v", res.Findings)
	}
}
