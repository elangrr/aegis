package analyzer

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Options controls filtering during analysis.
type Options struct {
	MinSeverity       Severity
	DisabledRules     map[string]bool
	SeverityOverrides map[string]Severity
	IncludeTests      bool
	IsExcluded        func(path string) bool
}

// Engine runs registered rules against parsed Gno source files.
type Engine struct {
	rules []Rule
}

// NewEngine creates an analyzer Engine with the provided rules.
func NewEngine(rules []Rule) *Engine {
	cp := make([]Rule, len(rules))
	copy(cp, rules)
	return &Engine{rules: cp}
}

// Rules returns metadata for all registered rules sorted by ID.
func (e *Engine) Rules() []RuleMetadata {
	out := make([]RuleMetadata, 0, len(e.rules))
	for _, r := range e.rules {
		out = append(out, r.Meta())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// ParseSource parses a single Gno source buffer into a FileContext.
func ParseSource(path string, src []byte) (*FileContext, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, src, parser.ParseComments)
	if err != nil {
		return nil, err
	}

	imports := make(map[string]string, len(file.Imports))
	for _, imp := range file.Imports {
		importPath := strings.Trim(imp.Path.Value, `"`)
		var alias string
		if imp.Name != nil {
			alias = imp.Name.Name
		} else {
			parts := strings.Split(importPath, "/")
			alias = parts[len(parts)-1]
		}
		imports[alias] = importPath
	}

	base := filepath.Base(path)
	isTest := strings.HasSuffix(base, "_test.gno") || strings.HasSuffix(base, "_filetest.gno")
	isRealm := detectRealm(path, file, imports)

	return &FileContext{
		Path:    path,
		Fset:    fset,
		AST:     file,
		Source:  src,
		Lines:   strings.Split(string(src), "\n"),
		IsTest:  isTest,
		IsRealm: isRealm,
		Imports: imports,
	}, nil
}

func detectRealm(path string, file *ast.File, imports map[string]string) bool {
	slash := filepath.ToSlash(path)
	if strings.Contains(slash, "/r/") || strings.HasPrefix(slash, "r/") {
		return true
	}
	if strings.Contains(slash, "/p/") || strings.HasPrefix(slash, "p/") {
		return false
	}
	// Heuristic: presence of Render(string) string or `cur realm` parameter or std/chain runtime imports.
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil {
			continue
		}
		if fn.Name.Name == "Render" {
			return true
		}
		if fn.Type.Params != nil {
			for _, field := range fn.Type.Params.List {
				if ident, ok := field.Type.(*ast.Ident); ok && ident.Name == "realm" {
					return true
				}
			}
		}
	}
	for _, imp := range imports {
		if imp == "std" || imp == "chain/runtime" || imp == "chain/banker" {
			return true
		}
	}
	return false
}

// AnalyzeSource parses and analyzes a single in-memory .gno file.
func (e *Engine) AnalyzeSource(path string, src []byte, opts Options) *Result {
	res := &Result{
		Target:   path,
		Findings: make([]Finding, 0),
	}
	ctx, err := ParseSource(path, src)
	if err != nil {
		res.ParseErrors = append(res.ParseErrors, ParseError{
			File:  path,
			Error: err.Error(),
		})
		return res
	}
	BuildPackageContext(filepath.Dir(ctx.Path), []*FileContext{ctx})
	res.FilesScanned = 1
	res.Findings = e.analyzeContext(ctx, opts)
	return res
}

// AnalyzeFiles analyzes a map of filename -> source bytes (used for live realm audits and tests).
func (e *Engine) AnalyzeFiles(target string, files map[string][]byte, opts Options) *Result {
	res := &Result{
		Target:   target,
		Findings: make([]Finding, 0),
	}
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	var contexts []*FileContext
	for _, p := range paths {
		if !strings.HasSuffix(p, ".gno") {
			continue
		}
		if !opts.IncludeTests && isTestFile(p) {
			continue
		}
		if opts.IsExcluded != nil && opts.IsExcluded(p) {
			continue
		}
		ctx, err := ParseSource(p, files[p])
		if err != nil {
			res.ParseErrors = append(res.ParseErrors, ParseError{
				File:  p,
				Error: err.Error(),
			})
			continue
		}
		contexts = append(contexts, ctx)
	}
	res.FilesScanned = len(contexts)
	res.Findings = append(res.Findings, e.analyzeFileContexts(contexts, opts)...)
	return res
}

// AnalyzePath walks a file or directory on disk and analyzes all matching .gno files.
func (e *Engine) AnalyzePath(target string, opts Options) (*Result, error) {
	info, err := os.Stat(target)
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", target, err)
	}

	res := &Result{
		Target:   target,
		Findings: make([]Finding, 0),
	}

	var files []string
	if !info.IsDir() {
		files = append(files, target)
	} else {
		err = filepath.WalkDir(target, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				name := d.Name()
				if name == ".git" || name == "node_modules" || name == "vendor" || name == "target" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".gno") {
				return nil
			}
			if !opts.IncludeTests && isTestFile(path) {
				return nil
			}
			if opts.IsExcluded != nil && opts.IsExcluded(path) {
				return nil
			}
			files = append(files, path)
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("walk %s: %w", target, err)
		}
	}

	sort.Strings(files)
	var contexts []*FileContext
	for _, f := range files {
		src, readErr := os.ReadFile(f)
		if readErr != nil {
			res.ParseErrors = append(res.ParseErrors, ParseError{
				File:  f,
				Error: readErr.Error(),
			})
			continue
		}
		ctx, parseErr := ParseSource(f, src)
		if parseErr != nil {
			res.ParseErrors = append(res.ParseErrors, ParseError{
				File:  f,
				Error: parseErr.Error(),
			})
			continue
		}
		contexts = append(contexts, ctx)
	}

	res.FilesScanned = len(contexts)
	res.Findings = append(res.Findings, e.analyzeFileContexts(contexts, opts)...)
	return res, nil
}

func (e *Engine) analyzeFileContexts(contexts []*FileContext, opts Options) []Finding {
	byDir := make(map[string][]*FileContext)
	var dirs []string
	for _, ctx := range contexts {
		dir := filepath.Dir(ctx.Path)
		if _, exists := byDir[dir]; !exists {
			dirs = append(dirs, dir)
		}
		byDir[dir] = append(byDir[dir], ctx)
	}
	for _, dir := range dirs {
		BuildPackageContext(dir, byDir[dir])
	}

	var findings []Finding
	for _, ctx := range contexts {
		findings = append(findings, e.analyzeContext(ctx, opts)...)
	}
	sortFindings(findings)
	return findings
}

func (e *Engine) analyzeContext(ctx *FileContext, opts Options) []Finding {
	ignores := parseIgnores(ctx)
	minRank := SeverityRank(opts.MinSeverity)
	var out []Finding

	for _, rule := range e.rules {
		meta := rule.Meta()
		if opts.DisabledRules != nil && opts.DisabledRules[strings.ToUpper(meta.ID)] {
			continue
		}
		findings := rule.Check(ctx)
		for _, f := range findings {
			if opts.SeverityOverrides != nil {
				if override, ok := opts.SeverityOverrides[strings.ToUpper(f.RuleID)]; ok {
					f.Severity = override
				}
			}
			if minRank > 0 && SeverityRank(f.Severity) < minRank {
				continue
			}
			if ignores.isIgnored(f.Line, f.RuleID) {
				continue
			}
			out = append(out, f)
		}
	}
	return out
}

func isTestFile(path string) bool {
	base := filepath.Base(path)
	return strings.HasSuffix(base, "_test.gno") || strings.HasSuffix(base, "_filetest.gno")
}

func sortFindings(findings []Finding) {
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		if ri, rj := SeverityRank(findings[i].Severity), SeverityRank(findings[j].Severity); ri != rj {
			return ri > rj
		}
		return findings[i].RuleID < findings[j].RuleID
	})
}

type ignoreSet struct {
	fileAll   bool
	fileRules map[string]bool
	lineAll   map[int]bool
	lineRules map[int]map[string]bool
}

func (s *ignoreSet) isIgnored(line int, ruleID string) bool {
	upper := strings.ToUpper(ruleID)
	if s.fileAll || s.fileRules[upper] {
		return true
	}
	if s.lineAll[line] {
		return true
	}
	if m, ok := s.lineRules[line]; ok && m[upper] {
		return true
	}
	return false
}

// parseIgnores supports:
//   - `//aegis:ignore` or `// aegis:ignore AEG001,AEG002` on the same line or line above
//   - `//aegis:ignore-file` or `//aegis:ignore-file AEG001` anywhere in file header comments
func parseIgnores(ctx *FileContext) *ignoreSet {
	set := &ignoreSet{
		fileRules: map[string]bool{},
		lineAll:   map[int]bool{},
		lineRules: map[int]map[string]bool{},
	}

	for idx, rawLine := range ctx.Lines {
		lineNum := idx + 1
		commentIdx := strings.Index(rawLine, "//")
		if commentIdx < 0 {
			continue
		}
		comment := strings.TrimSpace(rawLine[commentIdx+2:])
		codeBefore := strings.TrimSpace(rawLine[:commentIdx])

		if rest, ok := strings.CutPrefix(comment, "aegis:ignore-file"); ok {
			ids := parseRuleList(rest)
			if len(ids) == 0 {
				set.fileAll = true
			} else {
				for _, id := range ids {
					set.fileRules[id] = true
				}
			}
			continue
		}

		if rest, ok := strings.CutPrefix(comment, "aegis:ignore"); ok {
			// If comment is on its own line, it applies to the next line; if trailing, same line.
			targetLine := lineNum
			if codeBefore == "" {
				targetLine = lineNum + 1
			}
			ids := parseRuleList(rest)
			if len(ids) == 0 {
				set.lineAll[targetLine] = true
			} else {
				if set.lineRules[targetLine] == nil {
					set.lineRules[targetLine] = map[string]bool{}
				}
				for _, id := range ids {
					set.lineRules[targetLine][id] = true
				}
			}
		}
	}

	return set
}

func parseRuleList(rest string) []string {
	// Stop at any explanation after `--` or whitespace-delimited non-rule text.
	if before, _, found := strings.Cut(rest, "--"); found {
		rest = before
	}
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return nil
	}
	fields := strings.FieldsFunc(rest, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t'
	})
	var ids []string
	for _, f := range fields {
		u := strings.ToUpper(strings.TrimSpace(f))
		if strings.HasPrefix(u, "AEG") {
			ids = append(ids, u)
		}
	}
	return ids
}
