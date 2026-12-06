//go:build js && wasm

package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"syscall/js"

	"github.com/elangrr/aegis/internal/analyzer"
	"github.com/elangrr/aegis/internal/attest"
	"github.com/elangrr/aegis/internal/fetcher"
	"github.com/elangrr/aegis/internal/fixer"
	"github.com/elangrr/aegis/internal/rules"
)

const (
	aegisVersion   = "0.1.0"
	defaultKeyName = "mykey"
)

type scanSourceRequest struct {
	Filename    string `json:"filename"`
	Source      string `json:"source"`
	MinSeverity string `json:"min_severity"`
}

type scanSourceResponse struct {
	*analyzer.Result
	Score        attest.AuditScore   `json:"score"`
	SourceHash   string              `json:"source_hash"`
	Attestation  attest.Attestation  `json:"attestation"`
	GnokeyCmd    string              `json:"gnokey_cmd"`
	AdenaPayload attest.AdenaPayload `json:"adena_payload"`
}

type scanFilesRequest struct {
	Target      string            `json:"target"`
	Files       map[string]string `json:"files"`
	MinSeverity string            `json:"min_severity"`
	RPCURL      string            `json:"rpc_url,omitempty"`
}

type scanFilesResponse struct {
	Result       *analyzer.Result    `json:"result"`
	Files        map[string]string   `json:"files"`
	Score        attest.AuditScore   `json:"score"`
	SourceHash   string              `json:"source_hash"`
	Attestation  attest.Attestation  `json:"attestation"`
	GnokeyCmd    string              `json:"gnokey_cmd"`
	AdenaPayload attest.AdenaPayload `json:"adena_payload"`
}

type fixRequest struct {
	Filename    string `json:"filename"`
	Source      string `json:"source"`
	RuleID      string `json:"rule_id"`
	Line        int    `json:"line"`
	MinSeverity string `json:"min_severity"`
}

type fixResponse struct {
	Original     string              `json:"original"`
	Fixed        string              `json:"fixed"`
	Changed      bool                `json:"changed"`
	Applied      []fixer.AppliedFix  `json:"applied"`
	Unfixable    []string            `json:"unfixable,omitempty"`
	Diff         []fixer.DiffLine    `json:"diff"`
	Result       *analyzer.Result    `json:"result"`
	Score        attest.AuditScore   `json:"score"`
	SourceHash   string              `json:"source_hash"`
	Attestation  attest.Attestation  `json:"attestation"`
	GnokeyCmd    string              `json:"gnokey_cmd"`
	AdenaPayload attest.AdenaPayload `json:"adena_payload"`
}

type attestPayloadRequest struct {
	RealmPath    string            `json:"realm_path"`
	Files        map[string]string `json:"files"`
	RegistryPath string            `json:"registry_path"`
	RPCURL       string            `json:"rpc_url"`
	MinSeverity  string            `json:"min_severity"`
}

type attestPayloadResponse struct {
	Attestation  attest.Attestation  `json:"attestation"`
	GnokeyCmd    string              `json:"gnokey_cmd"`
	AdenaPayload attest.AdenaPayload `json:"adena_payload"`
}

func marshalJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return marshalError(fmt.Sprintf("marshal response: %v", err))
	}
	return string(b)
}

func marshalError(msg string) string {
	b, err := json.Marshal(map[string]string{"error": msg})
	if err != nil {
		return `{"error":"internal serialization error"}`
	}
	return string(b)
}

func buildOptions(minSeverityOverride string) (analyzer.Options, error) {
	var minSev analyzer.Severity
	if strings.TrimSpace(minSeverityOverride) != "" {
		parsed, ok := analyzer.ParseSeverity(minSeverityOverride)
		if !ok {
			return analyzer.Options{}, fmt.Errorf("invalid min_severity %q", minSeverityOverride)
		}
		minSev = parsed
	}
	return analyzer.Options{
		MinSeverity: minSev,
	}, nil
}

func effectiveRPCURL(override string) string {
	if u := strings.TrimSpace(override); u != "" {
		return u
	}
	return fetcher.DefaultRPCURL
}

func main() {
	engine := analyzer.NewEngine(rules.All())

	api := js.Global().Get("Object").New()

	api.Set("rules", js.FuncOf(func(_ js.Value, _ []js.Value) any {
		list := engine.Rules()
		if list == nil {
			list = []analyzer.RuleMetadata{}
		}
		return marshalJSON(list)
	}))

	api.Set("scanSource", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 1 {
			return marshalError("missing request JSON")
		}
		var req scanSourceRequest
		if err := json.Unmarshal([]byte(args[0].String()), &req); err != nil {
			return marshalError(fmt.Sprintf("invalid JSON body: %v", err))
		}
		opts, err := buildOptions(req.MinSeverity)
		if err != nil {
			return marshalError(err.Error())
		}

		filename := strings.TrimSpace(req.Filename)
		if filename == "" {
			filename = "realm.gno"
		}

		srcBytes := []byte(req.Source)
		res := engine.AnalyzeSource(filename, srcBytes, opts)
		files := map[string][]byte{filename: srcBytes}

		att := attest.BuildAttestation(filename, files, res, aegisVersion)
		rpcURL := effectiveRPCURL("")
		gnokeyCmd := attest.FormatGnokeyCommand(att, attest.DefaultRegistryPath, defaultKeyName, rpcURL)
		adenaPayload := attest.BuildAdenaPayload(att, attest.DefaultRegistryPath)

		return marshalJSON(scanSourceResponse{
			Result:       res,
			Score:        att.Score,
			SourceHash:   att.SourceHash,
			Attestation:  att,
			GnokeyCmd:    gnokeyCmd,
			AdenaPayload: adenaPayload,
		})
	}))

	api.Set("scanFiles", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 1 {
			return marshalError("missing request JSON")
		}
		var req scanFilesRequest
		if err := json.Unmarshal([]byte(args[0].String()), &req); err != nil {
			return marshalError(fmt.Sprintf("invalid JSON body: %v", err))
		}
		if len(req.Files) == 0 {
			return marshalError("files must not be empty")
		}
		opts, err := buildOptions(req.MinSeverity)
		if err != nil {
			return marshalError(err.Error())
		}

		target := strings.TrimSpace(req.Target)
		if target == "" {
			target = "local-realm"
		}

		rawFiles := make(map[string][]byte, len(req.Files))
		outFiles := make(map[string]string, len(req.Files))
		for name, content := range req.Files {
			clean := strings.TrimSpace(name)
			if clean == "" || !strings.HasSuffix(clean, ".gno") {
				continue
			}
			rawFiles[clean] = []byte(content)
			outFiles[clean] = content
		}
		if len(rawFiles) == 0 {
			return marshalError("no .gno files provided")
		}

		res := engine.AnalyzeFiles(target, rawFiles, opts)
		att := attest.BuildAttestation(target, rawFiles, res, aegisVersion)
		rpcURL := effectiveRPCURL(req.RPCURL)

		return marshalJSON(scanFilesResponse{
			Result:       res,
			Files:        outFiles,
			Score:        att.Score,
			SourceHash:   att.SourceHash,
			Attestation:  att,
			GnokeyCmd:    attest.FormatGnokeyCommand(att, attest.DefaultRegistryPath, defaultKeyName, rpcURL),
			AdenaPayload: attest.BuildAdenaPayload(att, attest.DefaultRegistryPath),
		})
	}))

	api.Set("fix", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 1 {
			return marshalError("missing request JSON")
		}
		var req fixRequest
		if err := json.Unmarshal([]byte(args[0].String()), &req); err != nil {
			return marshalError(fmt.Sprintf("invalid JSON body: %v", err))
		}
		opts, err := buildOptions(req.MinSeverity)
		if err != nil {
			return marshalError(err.Error())
		}

		filename := strings.TrimSpace(req.Filename)
		if filename == "" {
			filename = "realm.gno"
		}

		beforeRes := engine.AnalyzeSource(filename, []byte(req.Source), opts)
		fixRes := fixer.Apply(filename, req.Source, beforeRes.Findings, strings.TrimSpace(req.RuleID), req.Line)
		if fixRes.Applied == nil {
			fixRes.Applied = []fixer.AppliedFix{}
		}
		if fixRes.Diff == nil {
			fixRes.Diff = []fixer.DiffLine{}
		}

		fixedBytes := []byte(fixRes.Fixed)
		afterRes := engine.AnalyzeSource(filename, fixedBytes, opts)
		files := map[string][]byte{filename: fixedBytes}

		att := attest.BuildAttestation(filename, files, afterRes, aegisVersion)
		rpcURL := effectiveRPCURL("")
		gnokeyCmd := attest.FormatGnokeyCommand(att, attest.DefaultRegistryPath, defaultKeyName, rpcURL)
		adenaPayload := attest.BuildAdenaPayload(att, attest.DefaultRegistryPath)

		return marshalJSON(fixResponse{
			Original:     fixRes.Original,
			Fixed:        fixRes.Fixed,
			Changed:      fixRes.Changed,
			Applied:      fixRes.Applied,
			Unfixable:    fixRes.Unfixable,
			Diff:         fixRes.Diff,
			Result:       afterRes,
			Score:        att.Score,
			SourceHash:   att.SourceHash,
			Attestation:  att,
			GnokeyCmd:    gnokeyCmd,
			AdenaPayload: adenaPayload,
		})
	}))

	api.Set("attest", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 1 {
			return marshalError("missing request JSON")
		}
		var req attestPayloadRequest
		if err := json.Unmarshal([]byte(args[0].String()), &req); err != nil {
			return marshalError(fmt.Sprintf("invalid JSON body: %v", err))
		}

		realmPath := strings.TrimSpace(req.RealmPath)
		if realmPath == "" {
			return marshalError("realm_path is required")
		}
		if len(req.Files) == 0 {
			return marshalError("files must not be empty")
		}

		opts, err := buildOptions(req.MinSeverity)
		if err != nil {
			return marshalError(err.Error())
		}

		filesBytes := make(map[string][]byte, len(req.Files))
		for name, content := range req.Files {
			filesBytes[name] = []byte(content)
		}

		res := engine.AnalyzeFiles(realmPath, filesBytes, opts)

		registryPath := strings.TrimSpace(req.RegistryPath)
		if registryPath == "" {
			registryPath = attest.DefaultRegistryPath
		}
		rpcURL := effectiveRPCURL(req.RPCURL)

		att := attest.BuildAttestation(realmPath, filesBytes, res, aegisVersion)
		gnokeyCmd := attest.FormatGnokeyCommand(att, registryPath, defaultKeyName, rpcURL)
		adenaPayload := attest.BuildAdenaPayload(att, registryPath)

		return marshalJSON(attestPayloadResponse{
			Attestation:  att,
			GnokeyCmd:    gnokeyCmd,
			AdenaPayload: adenaPayload,
		})
	}))

	js.Global().Set("aegisWasm", api)

	select {}
}
