package attest

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/elangrr/aegis/internal/analyzer"
)

func TestComputeSourceHash_DeterminismAndLineEndings(t *testing.T) {
	filesLF := map[string][]byte{
		"b.gno": []byte("package demo\n\nfunc B() {}\n"),
		"a.gno": []byte("package demo\n\nfunc A() {}\n"),
	}
	filesCRLF := map[string][]byte{
		"a.gno": []byte("package demo\r\n\r\nfunc A() {}\r\n"),
		"b.gno": []byte("package demo\r\n\r\nfunc B() {}\r\n"),
	}

	h1 := ComputeSourceHash(filesLF)
	h2 := ComputeSourceHash(filesCRLF)

	if len(h1) != 64 {
		t.Fatalf("expected 64-char hex digest, got %d (%q)", len(h1), h1)
	}
	if h1 != strings.ToLower(h1) {
		t.Fatalf("expected lowercase hex digest, got %q", h1)
	}
	if h1 != h2 {
		t.Fatalf("expected identical hash across CRLF/LF and map order: %s != %s", h1, h2)
	}

	// Repeated calls should remain stable across Go randomized map iteration.
	for i := 0; i < 25; i++ {
		if got := ComputeSourceHash(filesLF); got != h1 {
			t.Fatalf("iteration %d produced different hash: %s != %s", i, got, h1)
		}
	}

	// Non-.gno files are ignored when .gno files are present.
	filesWithExtra := map[string][]byte{
		"a.gno":     filesLF["a.gno"],
		"b.gno":     filesLF["b.gno"],
		"README.md": []byte("# readme\n"),
		"gno.mod":   []byte("module gno.land/r/demo/app\n"),
	}
	if got := ComputeSourceHash(filesWithExtra); got != h1 {
		t.Fatalf("expected non-.gno files to be ignored when .gno files exist: %s != %s", got, h1)
	}

	// When no .gno files exist, all files are hashed deterministically.
	nonGnoA := map[string][]byte{
		"README.md": []byte("hello\r\nworld\r\n"),
		"gno.mod":   []byte("module demo\n"),
	}
	nonGnoB := map[string][]byte{
		"gno.mod":   []byte("module demo\r\n"),
		"README.md": []byte("hello\nworld\n"),
	}
	if hA, hB := ComputeSourceHash(nonGnoA), ComputeSourceHash(nonGnoB); hA != hB || len(hA) != 64 {
		t.Fatalf("expected deterministic fallback hash for non-.gno files: %s vs %s", hA, hB)
	}

	// Modifying file content changes the digest.
	modified := map[string][]byte{
		"a.gno": []byte("package demo\n\nfunc A() { panic(1) }\n"),
		"b.gno": filesLF["b.gno"],
	}
	if got := ComputeSourceHash(modified); got == h1 {
		t.Fatalf("expected modified content to change hash, still got %s", got)
	}
}

func makeFindings(crit, high, med, low, info int) *analyzer.Result {
	var findings []analyzer.Finding
	add := func(sev analyzer.Severity, n int) {
		for i := 0; i < n; i++ {
			findings = append(findings, analyzer.Finding{Severity: sev})
		}
	}
	add(analyzer.SeverityCritical, crit)
	add(analyzer.SeverityHigh, high)
	add(analyzer.SeverityMedium, med)
	add(analyzer.SeverityLow, low)
	add(analyzer.SeverityInfo, info)
	return &analyzer.Result{
		FilesScanned: 3,
		Findings:     findings,
	}
}

func TestComputeScore_BoundariesAndClamping(t *testing.T) {
	// Nil result should safely return 100 / A.
	nilScore := ComputeScore(nil)
	if nilScore.Score != 100 || nilScore.Grade != "A" || nilScore.Total != 0 {
		t.Fatalf("unexpected nil score: %+v", nilScore)
	}

	tests := []struct {
		name      string
		res       *analyzer.Result
		wantScore int
		wantGrade string
		wantTotal int
	}{
		{
			name:      "clean 100 A",
			res:       makeFindings(0, 0, 0, 0, 3),
			wantScore: 100,
			wantGrade: "A",
			wantTotal: 3,
		},
		{
			name:      "boundary 90 A",
			res:       makeFindings(0, 0, 0, 5, 0),
			wantScore: 90,
			wantGrade: "A",
			wantTotal: 5,
		},
		{
			name:      "score 85 B",
			res:       makeFindings(0, 1, 0, 0, 0),
			wantScore: 85,
			wantGrade: "B",
			wantTotal: 1,
		},
		{
			name:      "boundary 80 B",
			res:       makeFindings(0, 0, 0, 10, 0),
			wantScore: 80,
			wantGrade: "B",
			wantTotal: 10,
		},
		{
			name:      "boundary 79 C",
			res:       makeFindings(0, 1, 1, 0, 0),
			wantScore: 79,
			wantGrade: "C",
			wantTotal: 2,
		},
		{
			name:      "boundary 70 C",
			res:       makeFindings(1, 0, 0, 0, 0),
			wantScore: 70,
			wantGrade: "C",
			wantTotal: 1,
		},
		{
			name:      "boundary 69 D",
			res:       makeFindings(0, 1, 0, 8, 0),
			wantScore: 69,
			wantGrade: "D",
			wantTotal: 9,
		},
		{
			name:      "boundary 60 D",
			res:       makeFindings(1, 0, 0, 5, 0),
			wantScore: 60,
			wantGrade: "D",
			wantTotal: 6,
		},
		{
			name:      "boundary 59 F",
			res:       makeFindings(0, 1, 0, 13, 0),
			wantScore: 59,
			wantGrade: "F",
			wantTotal: 14,
		},
		{
			name:      "clamped at 0 F",
			res:       makeFindings(4, 2, 1, 1, 1),
			wantScore: 0,
			wantGrade: "F",
			wantTotal: 9,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ComputeScore(tc.res)
			if got.Score != tc.wantScore || got.Grade != tc.wantGrade || got.Total != tc.wantTotal {
				t.Fatalf("got %+v, want score=%d grade=%s total=%d", got, tc.wantScore, tc.wantGrade, tc.wantTotal)
			}
		})
	}
}

func TestBuildAttestation(t *testing.T) {
	files := map[string][]byte{
		"realm.gno": []byte("package demo\n"),
	}
	res := makeFindings(0, 1, 2, 1, 3)

	att := BuildAttestation("gno.land/r/demo/app", files, res, "")
	if att.RealmPath != "gno.land/r/demo/app" {
		t.Fatalf("unexpected RealmPath: %q", att.RealmPath)
	}
	if att.AegisVersion != "0.1.0" {
		t.Fatalf("expected default version 0.1.0, got %q", att.AegisVersion)
	}
	if att.FilesScanned != 3 {
		t.Fatalf("expected FilesScanned=3, got %d", att.FilesScanned)
	}
	if len(att.SourceHash) != 64 {
		t.Fatalf("expected 64-char hash, got %q", att.SourceHash)
	}
	if att.Score.Score != 71 || att.Score.Grade != "C" {
		t.Fatalf("expected score 71 (C), got %+v", att.Score)
	}

	// Nil analyzer result should not panic.
	nilAtt := BuildAttestation("gno.land/r/demo/app", files, nil, "1.2.3")
	if nilAtt.AegisVersion != "1.2.3" || nilAtt.Score.Score != 100 || nilAtt.FilesScanned != 0 {
		t.Fatalf("unexpected nil-result attestation: %+v", nilAtt)
	}
}

func TestFormatGnokeyCommand(t *testing.T) {
	att := Attestation{
		RealmPath:    "gno.land/r/demo/boards",
		SourceHash:   strings.Repeat("a", 64),
		AegisVersion: "0.2.0",
		Score: AuditScore{
			Score:    77,
			Grade:    "C",
			Critical: 0,
			High:     1,
			Medium:   1,
			Low:      1,
			Info:     4,
			Total:    7,
		},
	}

	cmdDefault := FormatGnokeyCommand(att, "", "", "")
	expectedParts := []string{
		"gnokey maketx call",
		"-pkgpath " + DefaultRegistryPath,
		"-func Publish",
		"-args gno.land/r/demo/boards",
		"-args " + strings.Repeat("a", 64),
		"-args 77",
		"-args 0",
		"-args 1",
		"-args 1",
		"-args 1",
		"-args 4",
		"-args 0.2.0",
		"-gas-fee 1000000ugnot",
		"-gas-wanted 5000000",
		"-broadcast",
		"-remote https://rpc.onyx.testnets.gno.land:443",
		"'<your-key>'",
	}
	for _, part := range expectedParts {
		if !strings.Contains(cmdDefault, part) {
			t.Fatalf("expected command to contain %q, got:\n%s", part, cmdDefault)
		}
	}

	// Special characters in key name / realm path should be shell-quoted safely.
	attSpecial := att
	attSpecial.RealmPath = "gno.land/r/demo/my'realm;rm -rf"
	cmdQuoted := FormatGnokeyCommand(attSpecial, "gno.land/r/custom/reg", "my key$1", "https://rpc.example.com:443")
	if !strings.Contains(cmdQuoted, `-pkgpath gno.land/r/custom/reg`) {
		t.Fatalf("expected custom registry path in command, got:\n%s", cmdQuoted)
	}
	if !strings.Contains(cmdQuoted, `'gno.land/r/demo/my'\''realm;rm -rf'`) {
		t.Fatalf("expected safely single-quoted realm path, got:\n%s", cmdQuoted)
	}
	if !strings.Contains(cmdQuoted, `'my key$1'`) {
		t.Fatalf("expected safely single-quoted key name, got:\n%s", cmdQuoted)
	}
}

func TestBuildAdenaPayload(t *testing.T) {
	att := Attestation{
		RealmPath:    "gno.land/r/demo/boards",
		SourceHash:   strings.Repeat("b", 64),
		AegisVersion: "0.1.0",
		Score: AuditScore{
			Score:    85,
			Grade:    "B",
			Critical: 0,
			High:     1,
			Medium:   0,
			Low:      0,
			Info:     2,
			Total:    3,
		},
	}

	payload := BuildAdenaPayload(att, "")
	if payload.RegistryPath != DefaultRegistryPath {
		t.Fatalf("expected default registry path, got %q", payload.RegistryPath)
	}
	if payload.Function != "Publish" {
		t.Fatalf("expected Publish function, got %q", payload.Function)
	}
	if payload.GasFee != 1000000 || payload.GasWanted != 5000000 {
		t.Fatalf("unexpected gas settings: fee=%d wanted=%d", payload.GasFee, payload.GasWanted)
	}
	if payload.Memo != "Aegis security attestation" {
		t.Fatalf("unexpected memo: %q", payload.Memo)
	}

	wantArgs := []string{
		"gno.land/r/demo/boards",
		strings.Repeat("b", 64),
		"85", "0", "1", "0", "0", "2", "0.1.0",
	}
	if len(payload.Args) != len(wantArgs) {
		t.Fatalf("expected %d args, got %d", len(wantArgs), len(payload.Args))
	}
	for i := range wantArgs {
		if payload.Args[i] != wantArgs[i] {
			t.Fatalf("arg[%d] = %q, want %q", i, payload.Args[i], wantArgs[i])
		}
	}

	if len(payload.Messages) != 1 {
		t.Fatalf("expected 1 message, got %d", len(payload.Messages))
	}
	msg := payload.Messages[0]
	if msg.Type != "/vm.m_call" {
		t.Fatalf("expected /vm.m_call message type, got %q", msg.Type)
	}
	if msg.Value["pkg_path"] != DefaultRegistryPath {
		t.Fatalf("expected pkg_path=%q, got %v", DefaultRegistryPath, msg.Value["pkg_path"])
	}
	if msg.Value["func"] != "Publish" {
		t.Fatalf("expected func=Publish, got %v", msg.Value["func"])
	}
	if msg.Value["caller"] != "" || msg.Value["send"] != "" {
		t.Fatalf("expected empty caller/send, got caller=%v send=%v", msg.Value["caller"], msg.Value["send"])
	}

	// Ensure payload marshals cleanly to JSON.
	if _, err := json.Marshal(payload); err != nil {
		t.Fatalf("failed to marshal AdenaPayload: %v", err)
	}
}

func TestQueryOnChainAttestation_MockRPC(t *testing.T) {
	hash := strings.Repeat("c", 64)
	renderBody := strings.Join([]string{
		"# Aegis Attestation",
		"- **Realm**: `gno.land/r/demo/boards`",
		"- **Source Hash**: `" + hash + "`",
		"- **Score**: 85 (B)",
		"- **Critical**: 0",
		"- **High**: 1",
		"- **Medium**: 0",
		"- **Low**: 0",
		"- **Info**: 2",
		"- **Auditor**: `g1auditoraddress123`",
		"- **Block Height**: 42001",
		"- **Aegis Version**: `0.1.0`",
	}, "\n")

	var gotPath, gotData string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/abci_query" {
			http.NotFound(w, r)
			return
		}
		gotPath = r.URL.Query().Get("path")
		gotData = r.URL.Query().Get("data")

		w.Header().Set("Content-Type", "application/json")
		resp := map[string]interface{}{
			"result": map[string]interface{}{
				"response": map[string]interface{}{
					"ResponseBase": map[string]interface{}{
						"Error": nil,
						"Data":  base64.StdEncoding.EncodeToString([]byte(renderBody)),
					},
				},
			},
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	rec, err := QueryOnChainAttestation(context.Background(), srv.URL, "", "gno.land/r/demo/boards")
	if err != nil {
		t.Fatalf("QueryOnChainAttestation failed: %v", err)
	}
	if rec == nil {
		t.Fatalf("expected non-nil OnChainRecord")
	}

	if gotPath != strconv.Quote("vm/qrender") {
		t.Fatalf("expected path %s, got %s", strconv.Quote("vm/qrender"), gotPath)
	}
	wantData := strconv.Quote(base64.StdEncoding.EncodeToString([]byte(DefaultRegistryPath + ":gno.land/r/demo/boards")))
	if gotData != wantData {
		t.Fatalf("expected data %s, got %s", wantData, gotData)
	}

	if rec.RealmPath != "gno.land/r/demo/boards" ||
		rec.SourceHash != hash ||
		rec.Score != 85 ||
		rec.Grade != "B" ||
		rec.Critical != 0 ||
		rec.High != 1 ||
		rec.Medium != 0 ||
		rec.Low != 0 ||
		rec.Info != 2 ||
		rec.Auditor != "g1auditoraddress123" ||
		rec.BlockHeight != 42001 ||
		rec.AegisVersion != "0.1.0" ||
		rec.RawRender != renderBody {
		t.Fatalf("unexpected parsed record: %+v", rec)
	}
}

func TestQueryOnChainAttestation_ValueLayoutJSON(t *testing.T) {
	hash := strings.Repeat("d", 64)
	jsonBody := `{"realm_path":"gno.land/r/demo/foo","source_hash":"` + hash + `","score":94,"critical":0,"high":0,"medium":1,"low":0,"info":1,"auditor":"g1test","block_height":999,"aegis_version":"0.2.0"}`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		resp := map[string]interface{}{
			"result": map[string]interface{}{
				"response": map[string]interface{}{
					"code":  0,
					"value": base64.StdEncoding.EncodeToString([]byte(jsonBody)),
				},
			},
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	rec, err := QueryOnChainAttestation(context.Background(), srv.URL, "gno.land/r/custom/aegis", "gno.land/r/demo/foo")
	if err != nil {
		t.Fatalf("QueryOnChainAttestation failed: %v", err)
	}
	if rec == nil {
		t.Fatalf("expected non-nil OnChainRecord")
	}
	if rec.SourceHash != hash || rec.Score != 94 || rec.Grade != "A" || rec.Medium != 1 || rec.Info != 1 || rec.BlockHeight != 999 {
		t.Fatalf("unexpected JSON-parsed record: %+v", rec)
	}
}

func TestQueryOnChainAttestation_NotFound(t *testing.T) {
	cases := []struct {
		name    string
		payload map[string]interface{}
	}{
		{
			name: "empty response data",
			payload: map[string]interface{}{
				"result": map[string]interface{}{
					"response": map[string]interface{}{
						"ResponseBase": map[string]interface{}{
							"Error": nil,
							"Data":  "",
						},
					},
				},
			},
		},
		{
			name: "not found render text",
			payload: map[string]interface{}{
				"result": map[string]interface{}{
					"response": map[string]interface{}{
						"value": base64.StdEncoding.EncodeToString([]byte("No attestation found for gno.land/r/demo/unknown")),
					},
				},
			},
		},
		{
			name: "empty json object",
			payload: map[string]interface{}{
				"result": map[string]interface{}{
					"response": map[string]interface{}{
						"value": base64.StdEncoding.EncodeToString([]byte("{}")),
					},
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(tc.payload)
			}))
			defer srv.Close()

			rec, err := QueryOnChainAttestation(context.Background(), srv.URL, "", "gno.land/r/demo/unknown")
			if err != nil {
				t.Fatalf("expected nil error for not-found, got %v", err)
			}
			if rec != nil {
				t.Fatalf("expected nil record for not-found, got %+v", rec)
			}
		})
	}
}

func TestQueryOnChainAttestation_Errors(t *testing.T) {
	if _, err := QueryOnChainAttestation(context.Background(), "https://rpc.onyx.testnets.gno.land:443", "", ""); err == nil {
		t.Fatal("expected error for empty realmPath")
	}

	srvErr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "internal error", http.StatusInternalServerError)
	}))
	defer srvErr.Close()

	if _, err := QueryOnChainAttestation(context.Background(), srvErr.URL, "", "gno.land/r/demo/boards"); err == nil {
		t.Fatal("expected error for HTTP 500 response")
	}
}
