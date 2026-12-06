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
	//aegis:ignore AEG001
	x := 1
	_ = x // aegis:ignore AEG002 -- intentional
}
`
	eng := NewEngine([]Rule{
		stubRule{id: "AEG001", line: 5},
		stubRule{id: "AEG002", line: 6},
		stubRule{id: "AEG003", line: 5},
	})
	res := eng.AnalyzeSource("r/demo/a.gno", []byte(src), Options{})
	if len(res.Findings) != 1 || res.Findings[0].RuleID != "AEG003" {
		t.Fatalf("expected only AEG003 to remain, got %+v", res.Findings)
	}
}
