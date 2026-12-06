package fetcher

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultRPCURL is the default Gno.land Onyx testnet Tendermint2 RPC endpoint.
	DefaultRPCURL = "https://rpc.onyx.testnets.gno.land:443"

	defaultTimeout     = 15 * time.Second
	maxRealmFiles      = 64
	maxRPCResponseSize = 4 << 20 // 4 MiB per RPC response
)

var defaultHTTPClient = &http.Client{
	Timeout: defaultTimeout,
}

// FetchResult contains the .gno source files fetched from a live Gno.land realm or package.
type FetchResult struct {
	RealmPath string
	RPCURL    string
	Files     map[string][]byte
}

// NormalizeRealmPath cleans and validates a Gno.land realm or package path.
// It strips leading http(s)://, trims leading/trailing slashes, prepends
// "gno.land/" when the path starts with "r/" or "p/", and rejects empty,
// malformed, or path-traversal ("..") paths.
func NormalizeRealmPath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", errors.New("realm path must not be empty")
	}

	lower := strings.ToLower(p)
	if strings.HasPrefix(lower, "https://") {
		p = p[len("https://"):]
	} else if strings.HasPrefix(lower, "http://") {
		p = p[len("http://"):]
	}

	p = strings.Trim(p, "/")
	if p == "" {
		return "", errors.New("realm path must not be empty")
	}

	if strings.Contains(p, "..") || strings.ContainsAny(p, " \t\r\n\\?#") {
		return "", fmt.Errorf("invalid realm path %q", raw)
	}

	if strings.HasPrefix(p, "r/") || strings.HasPrefix(p, "p/") {
		p = "gno.land/" + p
	}

	segments := strings.Split(p, "/")
	if len(segments) >= 3 && strings.HasSuffix(strings.ToLower(segments[0]), ".gno.land") && (segments[1] == "r" || segments[1] == "p") {
		segments[0] = "gno.land"
		p = strings.Join(segments, "/")
	}
	if len(segments) < 2 {
		return "", fmt.Errorf("invalid realm path %q: expected at least domain and package path", raw)
	}
	for _, seg := range segments {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("invalid realm path %q: empty or relative segment", raw)
		}
	}

	return p, nil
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

// FetchRealm fetches all .gno files for a realm path (e.g. "gno.land/r/demo/boards") via read-only RPC.
func FetchRealm(ctx context.Context, realmPath string, rpcURL string) (*FetchResult, error) {
	normPath, err := NormalizeRealmPath(realmPath)
	if err != nil {
		return nil, err
	}
	normRPC, err := normalizeRPCURL(rpcURL)
	if err != nil {
		return nil, err
	}

	listingBytes, err := abciQueryFile(ctx, defaultHTTPClient, normRPC, normPath)
	if err != nil {
		return nil, fmt.Errorf("list realm %q: %w", normPath, err)
	}

	filenames := parseGnoListing(string(listingBytes))
	if len(filenames) == 0 {
		return nil, fmt.Errorf("no .gno files found in realm %q", normPath)
	}

	files := make(map[string][]byte, len(filenames))
	for _, name := range filenames {
		filePath := normPath + "/" + name
		data, err := abciQueryFile(ctx, defaultHTTPClient, normRPC, filePath)
		if err != nil {
			return nil, fmt.Errorf("fetch file %q: %w", filePath, err)
		}
		files[name] = data
	}

	return &FetchResult{
		RealmPath: normPath,
		RPCURL:    normRPC,
		Files:     files,
	}, nil
}

func parseGnoListing(listing string) []string {
	lines := strings.Split(listing, "\n")
	seen := make(map[string]bool)
	out := make([]string, 0, len(lines))

	for _, line := range lines {
		name := strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if name == "" {
			continue
		}
		if !strings.HasSuffix(name, ".gno") {
			continue
		}
		// Reject any nested path or traversal returned by an untrusted RPC endpoint.
		if strings.Contains(name, "..") || strings.ContainsAny(name, "/\\") {
			continue
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
		if len(out) >= maxRealmFiles {
			break
		}
	}
	return out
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

func abciQueryFile(ctx context.Context, client *http.Client, rpcURL, dataPath string) ([]byte, error) {
	params := url.Values{}
	params.Set("path", strconv.Quote("vm/qfile"))
	params.Set("data", strconv.Quote(base64.StdEncoding.EncodeToString([]byte(dataPath))))
	endpoint := rpcURL + "/abci_query?" + params.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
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
		return nil, fmt.Errorf("abci query failed (code %d): %s", r.Code, r.Log)
	}

	var b64 string
	if r.ResponseBase != nil {
		errRaw := strings.TrimSpace(string(r.ResponseBase.Error))
		if errRaw != "" && errRaw != "null" {
			return nil, fmt.Errorf("abci query error: %s", errRaw)
		}
		b64 = r.ResponseBase.Data
	}
	if b64 == "" {
		b64 = r.Value
	}
	if b64 == "" {
		return nil, fmt.Errorf("empty abci response data for %q", dataPath)
	}

	decoded, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("decode base64 payload: %w", err)
	}
	return decoded, nil
}
