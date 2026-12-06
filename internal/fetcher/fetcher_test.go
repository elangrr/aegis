package fetcher

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestNormalizeRealmPath(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    string
		wantErr bool
	}{
		{name: "canonical realm", in: "gno.land/r/demo/boards", want: "gno.land/r/demo/boards"},
		{name: "https prefix and trailing slash", in: "https://gno.land/r/demo/boards/", want: "gno.land/r/demo/boards"},
		{name: "http prefix", in: "http://gno.land/p/demo/avl", want: "gno.land/p/demo/avl"},
		{name: "shorthand r/", in: "r/demo/boards", want: "gno.land/r/demo/boards"},
		{name: "shorthand leading slash /r/", in: "/r/demo/boards/", want: "gno.land/r/demo/boards"},
		{name: "shorthand p/", in: "p/demo/ufmt", want: "gno.land/p/demo/ufmt"},
		{name: "whitespace trimmed", in: "  gno.land/r/demo/users  ", want: "gno.land/r/demo/users"},
		{name: "empty", in: "", wantErr: true},
		{name: "only slashes", in: "///", wantErr: true},
		{name: "only scheme", in: "https://", wantErr: true},
		{name: "parent traversal", in: "gno.land/r/../secret", wantErr: true},
		{name: "dotdot anywhere", in: "r/demo/..boards", wantErr: true},
		{name: "empty segment", in: "gno.land/r//boards", wantErr: true},
		{name: "query string rejected", in: "gno.land/r/demo/boards?x=1", wantErr: true},
		{name: "spaces rejected", in: "gno.land/r/demo/my boards", wantErr: true},
		{name: "single segment rejected", in: "boards", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NormalizeRealmPath(tc.in)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("NormalizeRealmPath(%q) = %q, want error", tc.in, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("NormalizeRealmPath(%q) unexpected error: %v", tc.in, err)
			}
			if got != tc.want {
				t.Fatalf("NormalizeRealmPath(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func b64(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}

func decodeDataParam(raw string) (string, error) {
	unquoted, err := strconv.Unquote(raw)
	if err != nil {
		return "", err
	}
	decoded, err := base64.StdEncoding.DecodeString(unquoted)
	if err != nil {
		return "", err
	}
	return string(decoded), nil
}

func TestFetchRealm_ResponseBaseLayout(t *testing.T) {
	const realm = "gno.land/r/demo/boards"
	files := map[string]string{
		"boards.gno": "package boards\n\nfunc Render(path string) string { return \"ok\" }\n",
		"render.gno": "package boards\n\nfunc helper() {}\n",
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("expected GET, got %s", r.Method)
		}
		if r.URL.Path != "/abci_query" {
			http.NotFound(w, r)
			return
		}
		if gotPath := r.URL.Query().Get("path"); gotPath != `"vm/qfile"` {
			t.Errorf("unexpected abci path param: %q", gotPath)
		}
		dataParam, err := decodeDataParam(r.URL.Query().Get("data"))
		if err != nil {
			http.Error(w, "bad data param", http.StatusBadRequest)
			return
		}

		var payload string
		switch dataParam {
		case realm:
			payload = "boards.gno\nrender.gno\ngno.mod\nREADME.md\n../escape.gno\n"
		case realm + "/boards.gno":
			payload = files["boards.gno"]
		case realm + "/render.gno":
			payload = files["render.gno"]
		default:
			http.Error(w, "not found: "+dataParam, http.StatusNotFound)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      "",
			"result": map[string]any{
				"response": map[string]any{
					"ResponseBase": map[string]any{
						"Error": nil,
						"Data":  b64(payload),
						"Log":   "",
					},
				},
			},
		})
	}))
	defer srv.Close()

	res, err := FetchRealm(context.Background(), "https://gno.land/r/demo/boards/", srv.URL)
	if err != nil {
		t.Fatalf("FetchRealm failed: %v", err)
	}
	if res.RealmPath != realm {
		t.Fatalf("RealmPath = %q, want %q", res.RealmPath, realm)
	}
	if res.RPCURL != srv.URL {
		t.Fatalf("RPCURL = %q, want %q", res.RPCURL, srv.URL)
	}
	if len(res.Files) != 2 {
		t.Fatalf("len(Files) = %d, want 2 (keys: %v)", len(res.Files), res.Files)
	}
	for name, want := range files {
		if got := string(res.Files[name]); got != want {
			t.Errorf("Files[%q] = %q, want %q", name, got, want)
		}
	}
}

func TestFetchRealm_ValueLayout(t *testing.T) {
	const realm = "gno.land/r/demo/counter"
	const src = "package counter\n\nvar count int\n"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dataParam, _ := decodeDataParam(r.URL.Query().Get("data"))
		var payload string
		switch dataParam {
		case realm:
			payload = "counter.gno\r\ngno.mod\r\n"
		case realm + "/counter.gno":
			payload = src
		default:
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"result": map[string]any{
				"response": map[string]any{
					"code":  0,
					"value": b64(payload),
				},
			},
		})
	}))
	defer srv.Close()

	res, err := FetchRealm(context.Background(), "r/demo/counter", srv.URL)
	if err != nil {
		t.Fatalf("FetchRealm failed: %v", err)
	}
	if got := string(res.Files["counter.gno"]); got != src {
		t.Fatalf("Files[counter.gno] = %q, want %q", got, src)
	}
}

func TestFetchRealm_MaxFilesLimit(t *testing.T) {
	const realm = "gno.land/r/demo/many"
	var listing strings.Builder
	for i := 0; i < 80; i++ {
		fmt.Fprintf(&listing, "file_%02d.gno\n", i)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dataParam, _ := decodeDataParam(r.URL.Query().Get("data"))
		var payload string
		if dataParam == realm {
			payload = listing.String()
		} else {
			payload = "package many\n"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"result": map[string]any{
				"response": map[string]any{
					"ResponseBase": map[string]any{"Data": b64(payload)},
				},
			},
		})
	}))
	defer srv.Close()

	res, err := FetchRealm(context.Background(), realm, srv.URL)
	if err != nil {
		t.Fatalf("FetchRealm failed: %v", err)
	}
	if len(res.Files) != maxRealmFiles {
		t.Fatalf("len(Files) = %d, want max %d", len(res.Files), maxRealmFiles)
	}
}

func TestFetchRealm_Errors(t *testing.T) {
	t.Run("invalid path", func(t *testing.T) {
		if _, err := FetchRealm(context.Background(), "../bad", "http://127.0.0.1:1"); err == nil {
			t.Fatal("expected error for invalid path")
		}
	})

	t.Run("invalid rpc url", func(t *testing.T) {
		if _, err := FetchRealm(context.Background(), "gno.land/r/demo/boards", "ftp://rpc.gno.land"); err == nil {
			t.Fatal("expected error for invalid rpc url")
		}
	})

	t.Run("http 500", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "boom", http.StatusInternalServerError)
		}))
		defer srv.Close()

		if _, err := FetchRealm(context.Background(), "gno.land/r/demo/boards", srv.URL); err == nil {
			t.Fatal("expected error for HTTP 500")
		}
	})

	t.Run("rpc error payload", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"error":{"code":-32000,"message":"query failed"}}`))
		}))
		defer srv.Close()

		if _, err := FetchRealm(context.Background(), "gno.land/r/demo/boards", srv.URL); err == nil {
			t.Fatal("expected error for rpc error response")
		}
	})

	t.Run("abci ResponseBase.Error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"result":{"response":{"ResponseBase":{"Error":{"@type":"/tm.StringError","value":"package not found"}}}}}`))
		}))
		defer srv.Close()

		if _, err := FetchRealm(context.Background(), "gno.land/r/demo/missing", srv.URL); err == nil {
			t.Fatal("expected error for ResponseBase.Error")
		}
	})

	t.Run("no gno files", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"result": map[string]any{
					"response": map[string]any{
						"value": b64("gno.mod\nREADME.md\n"),
					},
				},
			})
		}))
		defer srv.Close()

		if _, err := FetchRealm(context.Background(), "gno.land/r/demo/empty", srv.URL); err == nil {
			t.Fatal("expected error when no .gno files exist")
		}
	})

	t.Run("cancelled context", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := FetchRealm(ctx, "gno.land/r/demo/boards", srv.URL); err == nil {
			t.Fatal("expected error for cancelled context")
		}
	})
}
