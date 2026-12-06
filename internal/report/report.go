package report

import (
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"

	"github.com/elangrr/aegis/internal/analyzer"
)

// Version is the aegis tool version reported in SARIF output.
const Version = "0.1.0"

// Format controls output serialization.
type Format string

const (
	FormatText  Format = "text"
	FormatJSON  Format = "json"
	FormatSARIF Format = "sarif"
)

// ParseFormat parses a case-insensitive report format string.
func ParseFormat(s string) (Format, bool) {
	switch Format(strings.ToLower(strings.TrimSpace(s))) {
	case FormatText:
		return FormatText, true
	case FormatJSON:
		return FormatJSON, true
	case FormatSARIF:
		return FormatSARIF, true
	default:
		return "", false
	}
}

// Write renders an analysis Result in the requested format.
func Write(w io.Writer, res *analyzer.Result, rules []analyzer.RuleMetadata, format Format) error {
	if res == nil {
		res = &analyzer.Result{Findings: []analyzer.Finding{}}
	}
	switch Format(strings.ToLower(strings.TrimSpace(string(format)))) {
	case "", FormatText:
		return writeText(w, res)
	case FormatJSON:
		return writeJSON(w, res)
	case FormatSARIF:
		return writeSARIF(w, res, rules)
	default:
		return fmt.Errorf("unsupported report format %q (expected text, json, or sarif)", format)
	}
}

func writeText(w io.Writer, res *analyzer.Result) error {
	findings := make([]analyzer.Finding, len(res.Findings))
	copy(findings, res.Findings)
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		if findings[i].Column != findings[j].Column {
			return findings[i].Column < findings[j].Column
		}
		if ri, rj := analyzer.SeverityRank(findings[i].Severity), analyzer.SeverityRank(findings[j].Severity); ri != rj {
			return ri > rj
		}
		return findings[i].RuleID < findings[j].RuleID
	})

	counts := map[analyzer.Severity]int{
		analyzer.SeverityCritical: 0,
		analyzer.SeverityHigh:     0,
		analyzer.SeverityMedium:   0,
		analyzer.SeverityLow:      0,
		analyzer.SeverityInfo:     0,
	}

	var b strings.Builder
	if len(findings) == 0 {
		b.WriteString("No issues found.\n")
	} else {
		currentFile := ""
		for i, f := range findings {
			counts[analyzer.Severity(strings.ToLower(string(f.Severity)))]++
			if f.File != currentFile {
				if i > 0 {
					b.WriteByte('\n')
				}
				currentFile = f.File
				fmt.Fprintf(&b, "%s\n", currentFile)
			}
			line := f.Line
			if line <= 0 {
				line = 1
			}
			col := f.Column
			if col <= 0 {
				col = 1
			}
			sev := strings.ToUpper(string(f.Severity))
			if sev == "" {
				sev = "INFO"
			}
			fmt.Fprintf(&b, "  [%s] %s %s:%d:%d\n", sev, f.RuleID, f.File, line, col)
			msg := strings.TrimSpace(f.Message)
			if msg == "" {
				msg = strings.TrimSpace(f.Title)
			}
			if msg != "" {
				fmt.Fprintf(&b, "    %s\n", msg)
			}
			if snippet := strings.TrimSpace(f.Snippet); snippet != "" {
				fmt.Fprintf(&b, "    | %s\n", snippet)
			}
			if suggestion := strings.TrimSpace(f.Suggestion); suggestion != "" {
				fmt.Fprintf(&b, "    fix: %s\n", suggestion)
			}
		}
	}

	if len(res.ParseErrors) > 0 {
		b.WriteString("\nParse errors:\n")
		for _, pe := range res.ParseErrors {
			fmt.Fprintf(&b, "  %s: %s\n", pe.File, pe.Error)
		}
	}

	b.WriteByte('\n')
	fmt.Fprintf(
		&b,
		"Summary: %d findings (critical: %d, high: %d, medium: %d, low: %d, info: %d) across %d files scanned",
		len(findings),
		counts[analyzer.SeverityCritical],
		counts[analyzer.SeverityHigh],
		counts[analyzer.SeverityMedium],
		counts[analyzer.SeverityLow],
		counts[analyzer.SeverityInfo],
		res.FilesScanned,
	)
	if len(res.ParseErrors) > 0 {
		fmt.Fprintf(&b, ", %d parse errors", len(res.ParseErrors))
	}
	b.WriteByte('\n')

	_, err := io.WriteString(w, b.String())
	return err
}

func writeJSON(w io.Writer, res *analyzer.Result) error {
	out := *res
	if out.Findings == nil {
		out.Findings = []analyzer.Finding{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(out)
}

const sarifSchemaURI = "https://json.schemastore.org/sarif-2.1.0.json"

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string            `json:"id"`
	Name                 string            `json:"name,omitempty"`
	ShortDescription     *sarifMessage     `json:"shortDescription,omitempty"`
	FullDescription      *sarifMessage     `json:"fullDescription,omitempty"`
	Help                 *sarifMessage     `json:"help,omitempty"`
	DefaultConfiguration *sarifRuleConfig  `json:"defaultConfiguration,omitempty"`
	Properties           map[string]string `json:"properties,omitempty"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifMessage    `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           sarifRegion           `json:"region"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int           `json:"startLine"`
	StartColumn int           `json:"startColumn"`
	EndLine     int           `json:"endLine,omitempty"`
	Snippet     *sarifMessage `json:"snippet,omitempty"`
}

func sarifLevel(sev analyzer.Severity) string {
	switch analyzer.Severity(strings.ToLower(string(sev))) {
	case analyzer.SeverityCritical, analyzer.SeverityHigh:
		return "error"
	case analyzer.SeverityMedium:
		return "warning"
	case analyzer.SeverityLow, analyzer.SeverityInfo:
		return "note"
	default:
		return "note"
	}
}

func writeSARIF(w io.Writer, res *analyzer.Result, rules []analyzer.RuleMetadata) error {
	sarifRules := make([]sarifRule, 0, len(rules))
	for _, r := range rules {
		sr := sarifRule{
			ID:   r.ID,
			Name: r.Title,
			DefaultConfiguration: &sarifRuleConfig{
				Level: sarifLevel(r.Severity),
			},
		}
		if r.Title != "" {
			sr.ShortDescription = &sarifMessage{Text: r.Title}
		}
		if r.Description != "" {
			sr.FullDescription = &sarifMessage{Text: r.Description}
		}
		if r.Suggestion != "" {
			sr.Help = &sarifMessage{Text: r.Suggestion}
		}
		props := map[string]string{}
		if r.Category != "" {
			props["category"] = r.Category
		}
		if r.Severity != "" {
			props["severity"] = string(r.Severity)
		}
		if len(props) > 0 {
			sr.Properties = props
		}
		sarifRules = append(sarifRules, sr)
	}

	results := make([]sarifResult, 0, len(res.Findings))
	for _, f := range res.Findings {
		startLine := f.Line
		if startLine < 1 {
			startLine = 1
		}
		startCol := f.Column
		if startCol < 1 {
			startCol = 1
		}
		region := sarifRegion{
			StartLine:   startLine,
			StartColumn: startCol,
		}
		if f.EndLine >= startLine {
			region.EndLine = f.EndLine
		}
		if strings.TrimSpace(f.Snippet) != "" {
			region.Snippet = &sarifMessage{Text: f.Snippet}
		}
		msg := strings.TrimSpace(f.Message)
		if msg == "" {
			msg = f.Title
		}
		results = append(results, sarifResult{
			RuleID:  f.RuleID,
			Level:   sarifLevel(f.Severity),
			Message: sarifMessage{Text: msg},
			Locations: []sarifLocation{
				{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{
							URI: filepath.ToSlash(f.File),
						},
						Region: region,
					},
				},
			},
		})
	}

	log := sarifLog{
		Schema:  sarifSchemaURI,
		Version: "2.1.0",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "aegis",
						Version:        Version,
						InformationURI: "https://github.com/elangrr/aegis",
						Rules:          sarifRules,
					},
				},
				Results: results,
			},
		},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(log)
}
