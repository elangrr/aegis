//go:build !windows

package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

func aegisStateDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return "/tmp/aegis", nil
	}
	dir := filepath.Join(home, ".aegis")
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", err
	}
	return dir, nil
}

func launchDetachedServer(stdout, stderr io.Writer, bindAddr, addr string, tailscale bool, configPath, rpcURL, workspaceDir string) int {
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(stderr, "aegis serve: resolve executable: %v\n", err)
		return 1
	}
	dir, err := aegisStateDir()
	if err != nil {
		fmt.Fprintf(stderr, "aegis serve: state dir: %v\n", err)
		return 1
	}
	pidFile := filepath.Join(dir, "aegis.pid")
	logFile := filepath.Join(dir, "aegis.log")

	if existingPID, alive := readAlivePID(pidFile); alive {
		fmt.Fprintf(stderr, "aegis serve: already running in background (pid %d); stop it with `aegis serve -stop`\n", existingPID)
		return 1
	}

	childArgs := []string{"serve", "-addr", addr}
	if tailscale {
		childArgs = append(childArgs, "-tailscale")
	}
	if strings.TrimSpace(configPath) != "" {
		childArgs = append(childArgs, "-config", configPath)
	}
	if strings.TrimSpace(rpcURL) != "" {
		childArgs = append(childArgs, "-rpc", rpcURL)
	}
	if strings.TrimSpace(workspaceDir) != "" {
		childArgs = append(childArgs, "-workspace", workspaceDir)
	}

	lf, err := os.OpenFile(logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		fmt.Fprintf(stderr, "aegis serve: open log %s: %v\n", logFile, err)
		return 1
	}
	defer lf.Close()

	cmd := exec.Command(exe, childArgs...)
	cmd.Stdout = lf
	cmd.Stderr = lf
	cmd.Stdin = nil
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

	if err := cmd.Start(); err != nil {
		fmt.Fprintf(stderr, "aegis serve: start detached process: %v\n", err)
		return 1
	}

	pid := cmd.Process.Pid
	_ = os.WriteFile(pidFile, []byte(strconv.Itoa(pid)+"\n"), 0644)
	_ = cmd.Process.Release()

	displayAddr := bindAddr
	if strings.HasPrefix(displayAddr, ":") {
		displayAddr = "127.0.0.1" + displayAddr
	}
	fmt.Fprintf(stdout, "aegis server started in background (pid %d)\n", pid)
	fmt.Fprintf(stdout, "  url:  http://%s\n", displayAddr)
	if strings.TrimSpace(workspaceDir) != "" {
		fmt.Fprintf(stdout, "  workspace: %s (read-only)\n", workspaceDir)
	}
	fmt.Fprintf(stdout, "  log:  %s\n", logFile)
	fmt.Fprintf(stdout, "  stop: aegis serve -stop\n")
	return 0
}

func readAlivePID(pidFile string) (int, bool) {
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		return 0, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 0 {
		return 0, false
	}
	if err := syscall.Kill(pid, 0); err != nil {
		return pid, false
	}
	return pid, true
}

func stopDetachedServer(stdout, stderr io.Writer) int {
	dir, err := aegisStateDir()
	if err != nil {
		fmt.Fprintf(stderr, "aegis serve: state dir: %v\n", err)
		return 1
	}
	pidFile := filepath.Join(dir, "aegis.pid")
	pid, alive := readAlivePID(pidFile)
	if !alive {
		_ = os.Remove(pidFile)
		fmt.Fprintln(stdout, "aegis server is not running")
		return 0
	}
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		fmt.Fprintf(stderr, "aegis serve: stop pid %d: %v\n", pid, err)
		return 1
	}
	_ = os.Remove(pidFile)
	fmt.Fprintf(stdout, "stopped aegis server (pid %d)\n", pid)
	return 0
}

func statusDetachedServer(stdout, stderr io.Writer) int {
	dir, err := aegisStateDir()
	if err != nil {
		fmt.Fprintf(stderr, "aegis serve: state dir: %v\n", err)
		return 1
	}
	pidFile := filepath.Join(dir, "aegis.pid")
	logFile := filepath.Join(dir, "aegis.log")
	if pid, alive := readAlivePID(pidFile); alive {
		fmt.Fprintf(stdout, "aegis server is running (pid %d, log: %s)\n", pid, logFile)
		return 0
	}
	fmt.Fprintln(stdout, "aegis server is stopped")
	return 1
}
