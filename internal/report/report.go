package report

import (
	"io"

	"github.com/elangrr/gnolint/internal/analyzer"
)

// Format controls output serialization.
type Format string

const (
	FormatText  Format = "text"
	FormatJSON  Format = "json"
	FormatSARIF Format = "sarif"
)

// Write renders an analysis Result in the requested format.
func Write(_ io.Writer, _ *analyzer.Result, _ []analyzer.RuleMetadata, _ Format) error {
	return nil
}
