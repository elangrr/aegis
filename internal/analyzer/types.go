package analyzer

import (
	"go/ast"
	"go/token"
	"strings"
)

// Severity represents the impact level of a finding.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// SeverityRank returns a numeric ordering where higher is more severe.
func SeverityRank(s Severity) int {
	switch Severity(strings.ToLower(string(s))) {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

// ParseSeverity parses a case-insensitive severity string.
func ParseSeverity(s string) (Severity, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return SeverityCritical, true
	case "high":
		return SeverityHigh, true
	case "medium":
		return SeverityMedium, true
	case "low":
		return SeverityLow, true
	case "info":
		return SeverityInfo, true
	default:
		return "", false
	}
}

// Finding represents a single security or reliability issue found in a .gno file.
type Finding struct {
	RuleID     string   `json:"rule_id"`
	Title      string   `json:"title"`
	Category   string   `json:"category"`
	Severity   Severity `json:"severity"`
	File       string   `json:"file"`
	Line       int      `json:"line"`
	Column     int      `json:"column"`
	EndLine    int      `json:"end_line,omitempty"`
	Message    string   `json:"message"`
	Suggestion string   `json:"suggestion,omitempty"`
	Snippet    string   `json:"snippet,omitempty"`
}

// RuleMetadata describes a rule for listing, docs, and SARIF output.
type RuleMetadata struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Category    string   `json:"category"`
	Severity    Severity `json:"severity"`
	Description string   `json:"description"`
	Suggestion  string   `json:"suggestion"`
}

// Rule is implemented by every static check in aegis.
type Rule interface {
	Meta() RuleMetadata
	Check(ctx *FileContext) []Finding
}

// PackageContext holds cross-file symbol and call-graph metadata for a Gno package directory.
type PackageContext struct {
	Dir             string
	Files           []*FileContext
	PackageVars     map[string]bool
	Functions       map[string]*ast.FuncDecl
	AuthHelpers     map[string]bool
	ExternalCallers map[string]bool
	StateMutators   map[string]bool
}

// FileContext holds the parsed AST, token FileSet, and raw lines of a single .gno file.
type FileContext struct {
	Path    string
	Fset    *token.FileSet
	AST     *ast.File
	Source  []byte
	Lines   []string
	IsTest  bool
	IsRealm bool
	Imports map[string]string // local alias (or last path segment) -> full import path
	Package *PackageContext   // non-nil when analyzed as part of a package
}

// PositionOf returns 1-based line and column for an AST node position.
func (c *FileContext) PositionOf(pos token.Pos) (int, int) {
	if !pos.IsValid() || c.Fset == nil {
		return 1, 1
	}
	p := c.Fset.Position(pos)
	return p.Line, p.Column
}

// LineText returns the trimmed source line (1-based) or empty string if out of bounds.
func (c *FileContext) LineText(line int) string {
	if line < 1 || line > len(c.Lines) {
		return ""
	}
	return strings.TrimSpace(c.Lines[line-1])
}

// NewFinding builds a Finding anchored at an AST node with automatic line/column/snippet extraction.
func (c *FileContext) NewFinding(meta RuleMetadata, node ast.Node, message string) Finding {
	line, col := c.PositionOf(node.Pos())
	endLine, _ := c.PositionOf(node.End())
	return Finding{
		RuleID:     meta.ID,
		Title:      meta.Title,
		Category:   meta.Category,
		Severity:   meta.Severity,
		File:       c.Path,
		Line:       line,
		Column:     col,
		EndLine:    endLine,
		Message:    message,
		Suggestion: meta.Suggestion,
		Snippet:    c.LineText(line),
	}
}

// ParseError records a file that could not be parsed as valid Gno/Go syntax.
type ParseError struct {
	File  string `json:"file"`
	Error string `json:"error"`
}

// Result is the full output of an analysis run.
type Result struct {
	Target       string       `json:"target"`
	FilesScanned int          `json:"files_scanned"`
	Findings     []Finding    `json:"findings"`
	ParseErrors  []ParseError `json:"parse_errors,omitempty"`
}

// MaxSeverity returns the highest severity among all findings (or empty if none).
func (r *Result) MaxSeverity() Severity {
	var best Severity
	bestRank := 0
	for _, f := range r.Findings {
		if rank := SeverityRank(f.Severity); rank > bestRank {
			bestRank = rank
			best = f.Severity
		}
	}
	return best
}
