package rules

import "github.com/elangrr/aegis/internal/analyzer"

// All returns every built-in aegis security rule.
func All() []analyzer.Rule {
	var all []analyzer.Rule
	all = append(all, AuthRules()...)
	all = append(all, ValueDoSRules()...)
	all = append(all, SafetyRules()...)
	all = append(all, AdvancedRules()...)
	return all
}
