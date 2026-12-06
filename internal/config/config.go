package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/elangrr/gnolint/internal/analyzer"
)

// Config controls which rules run, severity overrides, and file exclusions.
type Config struct {
	MinSeverity       analyzer.Severity            `json:"min_severity"`
	DisabledRules     []string                     `json:"disabled_rules"`
	Exclude           []string                     `json:"exclude"`
	IncludeTests      bool                         `json:"include_tests"`
	RPCURL            string                       `json:"rpc_url"`
	SeverityOverrides map[string]analyzer.Severity `json:"severity_overrides"`
}

// Default returns sensible defaults for gnolint.
func Default() Config {
	return Config{
		MinSeverity:       analyzer.SeverityInfo,
		DisabledRules:     nil,
		Exclude:           []string{"*_filetest.gno"},
		IncludeTests:      false,
		RPCURL:            "https://rpc.gno.land:443",
		SeverityOverrides: map[string]analyzer.Severity{},
	}
}

// IsRuleDisabled reports whether a rule ID is disabled in config.
func (c Config) IsRuleDisabled(ruleID string) bool {
	for _, id := range c.DisabledRules {
		if strings.EqualFold(strings.TrimSpace(id), ruleID) {
			return true
		}
	}
	return false
}

// EffectiveSeverity applies any configured severity override for a rule.
func (c Config) EffectiveSeverity(ruleID string, base analyzer.Severity) analyzer.Severity {
	if c.SeverityOverrides == nil {
		return base
	}
	for k, v := range c.SeverityOverrides {
		if strings.EqualFold(k, ruleID) {
			return v
		}
	}
	return base
}

// IsExcluded checks whether a file path matches any configured exclusion glob or directory segment.
func (c Config) IsExcluded(path string) bool {
	slash := filepath.ToSlash(path)
	base := filepath.Base(slash)
	for _, pattern := range c.Exclude {
		p := strings.TrimSpace(pattern)
		if p == "" {
			continue
		}
		if matched, _ := filepath.Match(p, base); matched {
			return true
		}
		if matched, _ := filepath.Match(p, slash); matched {
			return true
		}
		trimmed := strings.Trim(p, "/")
		if trimmed != "" && (strings.Contains(slash, "/"+trimmed+"/") || strings.HasPrefix(slash, trimmed+"/")) {
			return true
		}
	}
	return false
}

// Load reads and parses a .gnolint.toml file from disk.
func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config %s: %w", path, err)
	}
	return Parse(string(data))
}

// Parse parses a minimal TOML subset for .gnolint.toml without external dependencies.
func Parse(raw string) (Config, error) {
	cfg := Default()
	section := ""
	lines := strings.Split(raw, "\n")

	for i := 0; i < len(lines); i++ {
		line := stripTOMLComment(lines[i])
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}

		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			return Config{}, fmt.Errorf("line %d: expected key = value, got %q", i+1, line)
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])

		// Handle multi-line arrays.
		for strings.HasPrefix(val, "[") && !strings.HasSuffix(val, "]") && i+1 < len(lines) {
			i++
			next := strings.TrimSpace(stripTOMLComment(lines[i]))
			if next != "" {
				val += " " + next
			}
		}

		switch section {
		case "", "gnolint", "general":
			if err := applyTopKey(&cfg, key, val, i+1); err != nil {
				return Config{}, err
			}
		case "severity_overrides":
			sevStr, err := parseTOMLString(val)
			if err != nil {
				return Config{}, fmt.Errorf("line %d: %w", i+1, err)
			}
			sev, ok := analyzer.ParseSeverity(sevStr)
			if !ok {
				return Config{}, fmt.Errorf("line %d: invalid severity %q for %s", i+1, sevStr, key)
			}
			cfg.SeverityOverrides[strings.ToUpper(key)] = sev
		default:
			return Config{}, fmt.Errorf("line %d: unknown section [%s]", i+1, section)
		}
	}

	return cfg, nil
}

func applyTopKey(cfg *Config, key, val string, lineNum int) error {
	switch strings.ToLower(key) {
	case "min_severity":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: %w", lineNum, err)
		}
		sev, ok := analyzer.ParseSeverity(s)
		if !ok {
			return fmt.Errorf("line %d: invalid min_severity %q", lineNum, s)
		}
		cfg.MinSeverity = sev
	case "disabled_rules":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: %w", lineNum, err)
		}
		cfg.DisabledRules = arr
	case "exclude":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: %w", lineNum, err)
		}
		cfg.Exclude = arr
	case "include_tests":
		switch strings.ToLower(val) {
		case "true":
			cfg.IncludeTests = true
		case "false":
			cfg.IncludeTests = false
		default:
			return fmt.Errorf("line %d: include_tests must be true or false", lineNum)
		}
	case "rpc_url":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: %w", lineNum, err)
		}
		cfg.RPCURL = s
	default:
		return fmt.Errorf("line %d: unknown config key %q", lineNum, key)
	}
	return nil
}

func stripTOMLComment(line string) string {
	inQuote := false
	escaped := false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' && inQuote {
			escaped = true
			continue
		}
		if ch == '"' {
			inQuote = !inQuote
			continue
		}
		if ch == '#' && !inQuote {
			return line[:i]
		}
	}
	return line
}

func parseTOMLString(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1], nil
	}
	return "", fmt.Errorf("expected quoted string, got %q", raw)
}

func parseTOMLStringArray(raw string) ([]string, error) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, "[") || !strings.HasSuffix(s, "]") {
		return nil, fmt.Errorf("expected array [...], got %q", raw)
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return nil, nil
	}
	parts := strings.Split(inner, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		str, err := parseTOMLString(p)
		if err != nil {
			return nil, err
		}
		out = append(out, str)
	}
	return out, nil
}
