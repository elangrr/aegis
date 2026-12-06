//go:build windows

package main

import (
	"fmt"
	"io"
)

const windowsDaemonUnsupportedMsg = "aegis serve: -detach/-stop/-status are supported on Linux and macOS; on Windows run aegis serve in the foreground or as a Windows service"

func launchDetachedServer(_, stderr io.Writer, _, _ string, _ bool, _, _, _ string) int {
	fmt.Fprintln(stderr, windowsDaemonUnsupportedMsg)
	return 1
}

func stopDetachedServer(_, stderr io.Writer) int {
	fmt.Fprintln(stderr, windowsDaemonUnsupportedMsg)
	return 1
}

func statusDetachedServer(_, stderr io.Writer) int {
	fmt.Fprintln(stderr, windowsDaemonUnsupportedMsg)
	return 1
}
