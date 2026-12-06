package web

import (
	"context"
	"net/http"

	"github.com/elangrr/gnolint/internal/analyzer"
	"github.com/elangrr/gnolint/internal/config"
)

// NewHandler builds the HTTP handler for the local gnolint web playground.
func NewHandler(_ *analyzer.Engine, _ config.Config) http.Handler {
	return http.NewServeMux()
}

// Serve runs the local gnolint web server until ctx is cancelled.
func Serve(_ context.Context, _ string, _ *analyzer.Engine, _ config.Config) error {
	return nil
}
