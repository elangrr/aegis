package attest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/elangrr/aegis/internal/analyzer"
)

// DefaultRegistryPath is the on-chain Aegis Audit Registry realm on Gno.land Onyx testnet.
const DefaultRegistryPath = "gno.land/r/g1llc3lq3zmjtjdk29dk52munrzxt5ne746cl7r8/aegis"

const (
	// DefaultRPCURL is the default Gno.land Tendermint2 RPC endpoint.
	DefaultRPCURL = "https://rpc.onyx.testnets.gno.land:443"

	defaultAegisVersion = "0.1.0"
	defaultKeyName      = "<your-key>"
	defaultGasFee       = int64(1000000)
	defaultGasWanted    = int64(5000000)
	defaultMemo         = "Aegis security attestation"
	publishFuncName     = "Publish"

	defaultQueryTimeout = 15 * time.Second
	maxRPCResponseSize  = 4 << 20 // 4 MiB
)

var defaultHTTPClient = &http.Client{
	Timeout: defaultQueryTimeout,
}

// AuditScore summarizes deterministic security health for a scanned realm or package.
type AuditScore struct {
	Score    int    `json:"score"`
	Grade    string `json:"grade"`
	Critical int    `json:"critical"`
	High     int    `json:"high"`
	Medium   int    `json:"medium"`
	Low      int    `json:"low"`
	Info     int    `json:"info"`
	Total    int    `json:"total"`
}

// Attestation is the canonical payload published to the on-chain Aegis Registry realm.
type Attestation struct {
	RealmPath    string     `json:"realm_path"`
	SourceHash   string     `json:"source_hash"`
	AegisVersion string     `json:"aegis_version"`
	Score        AuditScore `json:"score"`
	FilesScanned int        `json:"files_scanned"`
}

// AdenaMessage represents a single /vm.m_call message for Adena wallet DoContract().
type AdenaMessage struct {
	Type  string                 `json:"type"`
	Value map[string]interface{} `json:"value"`
}

// AdenaPayload is a key-free browser signing request for window.adena.DoContract().
type AdenaPayload struct {
	RegistryPath string         `json:"registry_path"`
	Function     string         `json:"function"`
	Args         []string       `json:"args"`
	Messages     []AdenaMessage `json:"messages"`
	GasFee       int64          `json:"gasFee"`
	GasWanted    int64          `json:"gasWanted"`
	Memo         string         `json:"memo"`
}

// OnChainRecord represents an attestation fetched read-only from the Aegis Registry realm.
type OnChainRecord struct {
	RealmPath    string `json:"realm_path"`
	SourceHash   string `json:"source_hash"`
	Score        int    `json:"score"`
	Grade        string `json:"grade"`
	Critical     int    `json:"critical"`
	High         int    `json:"high"`
	Medium       int    `json:"medium"`
	Low          int    `json:"low"`
	Info         int    `json:"info"`
	Auditor      string `json:"auditor"`
	BlockHeight  int64  `json:"block_height"`
	AegisVersion string `json:"aegis_version"`
	RawRender    string `json:"raw_render,omitempty"`
}

// ComputeSourceHash returns a deterministic SHA-256 hex digest (64 lowercase hex chars)
// over sorted filenames. When at least one .gno file is present, only .gno files are hashed;
// otherwise all files in the map are hashed. Line endings are normalized to LF so the hash
// is identical across operating systems and map iteration orders.
func ComputeSourceHash(files map[string][]byte) string {
	gnoNames := make([]string, 0, len(files))
	allNames := make([]string, 0, len(files))
	for name := range files {
		allNames = append(allNames, name)
		if strings.HasSuffix(name, ".gno") {
			gnoNames = append(gnoNames, name)
		}
	}

	selected := allNames
	if len(gnoNames) > 0 {
		selected = gnoNames
	}
	sort.Strings(selected)

	h := sha256.New()
	for _, name := range selected {
		norm := normalizeLF(files[name])
		h.Write([]byte(name))
		h.Write([]byte{0})
		h.Write([]byte(strconv.Itoa(len(norm))))
		h.Write([]byte{0})
		h.Write(norm)
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func normalizeLF(data []byte) []byte {
	if !bytes.ContainsRune(data, '\r') {
		return data
	}
	out := bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	out = bytes.ReplaceAll(out, []byte("\r"), []byte("\n"))
	return out
}

// ComputeScore computes a deterministic 0-100 audit score and letter grade from findings.
// A nil result is treated as a clean scan (100 / "A").
func ComputeScore(res *analyzer.Result) AuditScore {
	if res == nil {
		return AuditScore{Score: 100, Grade: "A"}
	}

	var s AuditScore
	for _, f := range res.Findings {
		switch analyzer.Severity(strings.ToLower(strings.TrimSpace(string(f.Severity)))) {
		case analyzer.SeverityCritical:
			s.Critical++
		case analyzer.SeverityHigh:
			s.High++
		case analyzer.SeverityMedium:
			s.Medium++
		case analyzer.SeverityLow:
			s.Low++
		case analyzer.SeverityInfo:
			s.Info++
		}
		s.Total++
	}

	score := 100 - s.Critical*30 - s.High*15 - s.Medium*6 - s.Low*2
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}

	s.Score = score
	s.Grade = gradeForScore(score)
	return s
}

func gradeForScore(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 80:
		return "B"
	case score >= 70:
		return "C"
	case score >= 60:
		return "D"
	default:
		return "F"
	}
}

// BuildAttestation constructs the canonical Attestation payload for a scanned realm.
func BuildAttestation(realmPath string, files map[string][]byte, res *analyzer.Result, version string) Attestation {
	ver := strings.TrimSpace(version)
	if ver == "" {
		ver = defaultAegisVersion
	}

	filesScanned := 0
	if res != nil {
		filesScanned = res.FilesScanned
	}

	return Attestation{
		RealmPath:    strings.TrimSpace(realmPath),
		SourceHash:   ComputeSourceHash(files),
		AegisVersion: ver,
		Score:        ComputeScore(res),
		FilesScanned: filesScanned,
	}
}

func publishArgs(att Attestation) []string {
	ver := strings.TrimSpace(att.AegisVersion)
	if ver == "" {
		ver = defaultAegisVersion
	}
	return []string{
		att.RealmPath,
		att.SourceHash,
		strconv.Itoa(att.Score.Score),
		strconv.Itoa(att.Score.Critical),
		strconv.Itoa(att.Score.High),
		strconv.Itoa(att.Score.Medium),
		strconv.Itoa(att.Score.Low),
		strconv.Itoa(att.Score.Info),
		ver,
	}
}

// FormatGnokeyCommand formats a key-free, copy-pasteable gnokey maketx call command
// to publish an attestation to the on-chain Aegis Registry realm.
func FormatGnokeyCommand(att Attestation, registryPath, keyName, rpcURL string) string {
	reg := strings.TrimSpace(registryPath)
	if reg == "" {
		reg = DefaultRegistryPath
	}
	key := strings.TrimSpace(keyName)
	if key == "" {
		key = defaultKeyName
	}
	rpc := strings.TrimSpace(rpcURL)
	if rpc == "" {
		rpc = DefaultRPCURL
	}

	parts := []string{
		"gnokey", "maketx", "call",
		"-pkgpath", shellQuote(reg),
		"-func", publishFuncName,
	}
	for _, arg := range publishArgs(att) {
		parts = append(parts, "-args", shellQuote(arg))
	}
	parts = append(parts,
		"-gas-fee", fmt.Sprintf("%dugnot", defaultGasFee),
		"-gas-wanted", strconv.FormatInt(defaultGasWanted, 10),
		"-broadcast",
		"-remote", shellQuote(rpc),
		shellQuote(key),
	)
	return strings.Join(parts, " ")
}

func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	if isShellSafe(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func isShellSafe(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		isSafePunct := c == '_' || c == '.' || c == '/' || c == ':' || c == '@' || c == '+' || c == '-'
		if !isAlpha && !isDigit && !isSafePunct {
			return false
		}
	}
	return true
}

// BuildAdenaPayload builds the key-free /vm.m_call payload for window.adena.DoContract().
func BuildAdenaPayload(att Attestation, registryPath string) AdenaPayload {
	reg := strings.TrimSpace(registryPath)
	if reg == "" {
		reg = DefaultRegistryPath
	}

	args := publishArgs(att)
	msgArgs := make([]string, len(args))
	copy(msgArgs, args)

	return AdenaPayload{
		RegistryPath: reg,
		Function:     publishFuncName,
		Args:         args,
		Messages: []AdenaMessage{
			{
				Type: "/vm.m_call",
				Value: map[string]interface{}{
					"caller":   "",
					"send":     "",
					"pkg_path": reg,
					"func":     publishFuncName,
					"args":     msgArgs,
				},
			},
		},
		GasFee:    defaultGasFee,
		GasWanted: defaultGasWanted,
		Memo:      defaultMemo,
	}
}

type abciRPCResponse struct {
	Error *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    string `json:"data"`
	} `json:"error"`
	Result *struct {
		Response *struct {
			Code         int    `json:"code"`
			Log          string `json:"log"`
			Value        string `json:"value"`
			ResponseBase *struct {
				Error json.RawMessage `json:"Error"`
				Data  string          `json:"Data"`
				Log   string          `json:"Log"`
			} `json:"ResponseBase"`
		} `json:"response"`
	} `json:"result"`
}

func normalizeRPCURL(raw string) (string, error) {
	u := strings.TrimSpace(raw)
	if u == "" {
		u = DefaultRPCURL
	}
	u = strings.TrimRight(u, "/")
	parsed, err := url.Parse(u)
	if err != nil {
		return "", fmt.Errorf("invalid rpc url %q: %w", raw, err)
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return "", fmt.Errorf("invalid rpc url %q: must use http or https with a host", raw)
	}
	return u, nil
}

// QueryOnChainAttestation performs a read-only Tendermint2 abci_query (vm/qrender) against
// the Aegis Registry realm. It returns (nil, nil) when no attestation exists yet.
func QueryOnChainAttestation(ctx context.Context, rpcURL, registryPath, realmPath string) (*OnChainRecord, error) {
	normRPC, err := normalizeRPCURL(rpcURL)
	if err != nil {
		return nil, err
	}
	reg := strings.TrimSpace(registryPath)
	if reg == "" {
		reg = DefaultRegistryPath
	}
	realm := strings.TrimSpace(realmPath)
	if realm == "" {
		return nil, errors.New("realm path must not be empty")
	}

	queryData := reg + ":" + realm
	params := url.Values{}
	params.Set("path", strconv.Quote("vm/qrender"))
	params.Set("data", strconv.Quote(base64.StdEncoding.EncodeToString([]byte(queryData))))
	endpoint := normRPC + "/abci_query?" + params.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := defaultHTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("rpc request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, fmt.Errorf("rpc returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRPCResponseSize))
	if err != nil {
		return nil, fmt.Errorf("read rpc response: %w", err)
	}

	var rpcResp abciRPCResponse
	if err := json.Unmarshal(body, &rpcResp); err != nil {
		return nil, fmt.Errorf("decode rpc json: %w", err)
	}
	if rpcResp.Error != nil {
		msg := rpcResp.Error.Message
		if rpcResp.Error.Data != "" {
			msg += ": " + rpcResp.Error.Data
		}
		return nil, fmt.Errorf("rpc error (%d): %s", rpcResp.Error.Code, msg)
	}
	if rpcResp.Result == nil || rpcResp.Result.Response == nil {
		return nil, errors.New("rpc response missing result.response")
	}

	r := rpcResp.Result.Response
	if r.Code != 0 {
		if looksNotFound(r.Log) {
			return nil, nil
		}
		return nil, fmt.Errorf("abci query failed (code %d): %s", r.Code, r.Log)
	}

	var b64 string
	if r.ResponseBase != nil {
		errRaw := strings.TrimSpace(string(r.ResponseBase.Error))
		if errRaw != "" && errRaw != "null" {
			if looksNotFound(errRaw) || looksNotFound(r.ResponseBase.Log) {
				return nil, nil
			}
			return nil, fmt.Errorf("abci query error: %s", errRaw)
		}
		b64 = r.ResponseBase.Data
	}
	if b64 == "" {
		b64 = r.Value
	}
	if b64 == "" {
		return nil, nil
	}

	decoded, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("decode base64 payload: %w", err)
	}

	raw := string(decoded)
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}

	return parseOnChainRender(realm, raw), nil
}

func looksNotFound(s string) bool {
	lower := strings.ToLower(strings.TrimSpace(s))
	if lower == "" || lower == "null" || lower == "none" || lower == "404" {
		return true
	}
	markers := []string{
		"not found",
		"no attestation",
		"no audit",
		"does not exist",
		"unknown realm",
		"unattested",
	}
	for _, m := range markers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

func parseOnChainRender(realmPath, raw string) *OnChainRecord {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}

	// Support JSON render payloads directly.
	if strings.HasPrefix(trimmed, "{") {
		var rec OnChainRecord
		if err := json.Unmarshal([]byte(trimmed), &rec); err == nil {
			if rec.SourceHash == "" && rec.Score == 0 && rec.Grade == "" &&
				rec.Auditor == "" && rec.BlockHeight == 0 && rec.AegisVersion == "" &&
				rec.Critical == 0 && rec.High == 0 && rec.Medium == 0 && rec.Low == 0 && rec.Info == 0 {
				return nil
			}
			if rec.RealmPath == "" {
				rec.RealmPath = realmPath
			}
			if rec.Grade == "" {
				rec.Grade = gradeForScore(rec.Score)
			}
			rec.RawRender = raw
			return &rec
		}
	}

	rec := &OnChainRecord{
		RealmPath: realmPath,
		RawRender: raw,
	}
	var matched bool
	var hasScore bool

	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := splitRenderKV(line)
		if !ok {
			continue
		}
		switch normalizeKey(k) {
		case "realm", "realm path", "realm_path":
			if v != "" {
				rec.RealmPath = v
				matched = true
			}
		case "source hash", "source_hash", "hash", "sha256":
			if v != "" {
				rec.SourceHash = v
				matched = true
			}
		case "score", "audit score":
			if n, grade, ok := parseScoreValue(v); ok {
				rec.Score = n
				hasScore = true
				matched = true
				if grade != "" && rec.Grade == "" {
					rec.Grade = grade
				}
			}
		case "grade":
			if g := cleanGrade(v); g != "" {
				rec.Grade = g
				matched = true
			}
		case "critical":
			if n, ok := parseLeadingInt(v); ok {
				rec.Critical = n
				matched = true
			}
		case "high":
			if n, ok := parseLeadingInt(v); ok {
				rec.High = n
				matched = true
			}
		case "medium":
			if n, ok := parseLeadingInt(v); ok {
				rec.Medium = n
				matched = true
			}
		case "low":
			if n, ok := parseLeadingInt(v); ok {
				rec.Low = n
				matched = true
			}
		case "info":
			if n, ok := parseLeadingInt(v); ok {
				rec.Info = n
				matched = true
			}
		case "auditor", "publisher", "sender":
			if v != "" {
				rec.Auditor = v
				matched = true
			}
		case "block", "block height", "block_height", "height":
			if n, ok := parseLeadingInt64(v); ok {
				rec.BlockHeight = n
				matched = true
			}
		case "version", "aegis version", "aegis_version":
			if v != "" {
				rec.AegisVersion = v
				matched = true
			}
		}
	}

	if !matched && looksNotFound(trimmed) {
		return nil
	}
	if hasScore && rec.Grade == "" {
		rec.Grade = gradeForScore(rec.Score)
	}
	return rec
}

func splitRenderKV(line string) (string, string, bool) {
	s := strings.TrimSpace(strings.TrimSuffix(line, "\r"))
	if s == "" {
		return "", "", false
	}

	// Markdown table row: | Key | Value |
	if strings.HasPrefix(s, "|") && strings.HasSuffix(s, "|") {
		cells := strings.Split(strings.Trim(s, "|"), "|")
		if len(cells) >= 2 {
			k := cleanMarkdownToken(cells[0])
			v := cleanMarkdownToken(cells[1])
			if k != "" && !strings.HasPrefix(k, "---") {
				return k, v, true
			}
		}
		return "", "", false
	}

	// Strip leading list bullet or heading prefix.
	s = strings.TrimLeft(s, "-*# ")
	idx := strings.IndexByte(s, ':')
	if idx <= 0 {
		return "", "", false
	}
	k := cleanMarkdownToken(s[:idx])
	v := cleanMarkdownToken(s[idx+1:])
	if k == "" {
		return "", "", false
	}
	return k, v, true
}

func cleanMarkdownToken(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "**", "")
	s = strings.Trim(s, "`")
	return strings.TrimSpace(s)
}

func normalizeKey(k string) string {
	return strings.ToLower(strings.Join(strings.Fields(k), " "))
}

func parseScoreValue(v string) (int, string, bool) {
	n, ok := parseLeadingInt(v)
	if !ok {
		return 0, "", false
	}
	var grade string
	if start := strings.IndexByte(v, '('); start >= 0 {
		if end := strings.IndexByte(v[start+1:], ')'); end > 0 {
			grade = cleanGrade(v[start+1 : start+1+end])
		}
	}
	return n, grade, true
}

func cleanGrade(v string) string {
	g := strings.ToUpper(strings.TrimSpace(v))
	switch g {
	case "A", "B", "C", "D", "F":
		return g
	default:
		return ""
	}
}

func parseLeadingInt(v string) (int, bool) {
	n, ok := parseLeadingInt64(v)
	return int(n), ok
}

func parseLeadingInt64(v string) (int64, bool) {
	s := strings.TrimSpace(v)
	if s == "" {
		return 0, false
	}
	end := 0
	if s[0] == '-' {
		end = 1
	}
	for end < len(s) && s[end] >= '0' && s[end] <= '9' {
		end++
	}
	if end == 0 || (end == 1 && s[0] == '-') {
		return 0, false
	}
	n, err := strconv.ParseInt(s[:end], 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}
