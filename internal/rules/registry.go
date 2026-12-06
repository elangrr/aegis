package rules

import "github.com/elangrr/gnolint/internal/analyzer"

// All returns every built-in gnolint security rule.
func All() []analyzer.Rule {
	var all []analyzer.Rule
	all = append(all, AuthRules()...)
	all = append(all, ValueDoSRules()...)
	all = append(all, SafetyRules()...)
	return all
}
