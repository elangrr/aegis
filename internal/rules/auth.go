package rules

import (
	"fmt"
	"go/ast"
	"go/token"
	"strconv"
	"strings"

	"github.com/elangrr/aegis/internal/analyzer"
)

// AuthRules returns the Access Control & Realm Crossing security rules (AEG001-AEG004).
func AuthRules() []analyzer.Rule {
	return []analyzer.Rule{
		&gno001Rule{},
		&gno002Rule{},
		&gno003Rule{},
		&gno004Rule{},
	}
}

// -----------------------------------------------------------------------------
// AEG001: Missing caller/origin check in state-mutating exported realm function
// -----------------------------------------------------------------------------

type gno001Rule struct{}

func (r *gno001Rule) Meta() analyzer.RuleMetadata {
	return analyzer.RuleMetadata{
		ID:          "AEG001",
		Title:       "Missing caller/origin check in state-mutating realm function",
		Category:    "access-control",
		Severity:    analyzer.SeverityHigh,
		Description: "An exported realm function mutates package-level state or transfers/mints/burns coins without verifying caller identity or origin.",
		Suggestion:  "Add an explicit authorization check using runtime.PreviousRealm().Address() (or std.PreviousRealm().Addr()), runtime.AssertOriginCall(), or an Ownable/admin guard before mutating state or moving funds.",
	}
}

var authReadOnlyPrefixes = []string{
	"Get",
	"Is",
	"Has",
	"List",
	"Count",
	"Query",
	"Read",
	"View",
	"Info",
	"Balance",
	"Total",
}

var authMutatingMethods = map[string]bool{
	"Set":        true,
	"Remove":     true,
	"Delete":     true,
	"Append":     true,
	"SendCoins":  true,
	"IssueCoins": true,
	"BurnCoins":  true,
}

var authCheckKeywords = []string{
	"previousrealm",
	"previous",
	"origincaller",
	"assertorigincall",
	"currentrealm",
	"assertisadmin",
	"ownable",
	"requireadmin",
	"onlyadmin",
	"isadmin",
	"checkowner",
	"assertowned",
	"assertadmin",
	"assertowner",
	"onlyowner",
	"requireowner",
	"checkadmin",
	"hasrole",
	"requirerole",
	"assertrole",
	"isauthorized",
}

func (r *gno001Rule) Check(ctx *analyzer.FileContext) []analyzer.Finding {
	if !ctx.IsRealm || ctx.AST == nil {
		return nil
	}

	pkgVars := authCollectPackageVars(ctx.AST)
	authHelpers := authCollectCallerHelpers(ctx.AST)
	var stateMutators map[string]bool
	if ctx.Package != nil {
		for k, v := range ctx.Package.PackageVars {
			if v {
				pkgVars[k] = true
			}
		}
		for k, v := range ctx.Package.AuthHelpers {
			if v {
				authHelpers[k] = true
			}
		}
		stateMutators = ctx.Package.StateMutators
	}
	meta := r.Meta()
	var findings []analyzer.Finding

	for _, decl := range ctx.AST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || fn.Body == nil {
			continue
		}
		name := fn.Name.Name
		if name == "Render" || name == "init" || !ast.IsExported(name) {
			continue
		}
		if authIsReadOnlyName(name) {
			continue
		}

		localVars := authCollectLocalVars(fn)
		mutation := authFindStateMutation(fn.Body, pkgVars, localVars, stateMutators)
		if mutation == "" {
			continue
		}
		if authHasCallerCheck(fn.Body, authHelpers) {
			continue
		}

		msg := fmt.Sprintf("exported realm function %q %s without a caller/origin authorization check", name, mutation)
		findings = append(findings, ctx.NewFinding(meta, fn, msg))
	}

	return findings
}

func authIsReadOnlyName(name string) bool {
	for _, prefix := range authReadOnlyPrefixes {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func authCollectPackageVars(file *ast.File) map[string]bool {
	vars := make(map[string]bool)
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.VAR {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for _, ident := range vs.Names {
				if ident.Name != "_" {
					vars[ident.Name] = true
				}
			}
		}
	}
	return vars
}

func authCollectLocalVars(fn *ast.FuncDecl) map[string]bool {
	locals := make(map[string]bool)
	addFields := func(fl *ast.FieldList) {
		if fl == nil {
			return
		}
		for _, f := range fl.List {
			for _, n := range f.Names {
				if n.Name != "_" {
					locals[n.Name] = true
				}
			}
		}
	}
	addFields(fn.Type.Params)
	addFields(fn.Type.Results)

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			if node.Tok == token.DEFINE {
				for _, lhs := range node.Lhs {
					if ident, ok := lhs.(*ast.Ident); ok && ident.Name != "_" {
						locals[ident.Name] = true
					}
				}
			}
		case *ast.GenDecl:
			if node.Tok == token.VAR {
				for _, spec := range node.Specs {
					if vs, ok := spec.(*ast.ValueSpec); ok {
						for _, ident := range vs.Names {
							if ident.Name != "_" {
								locals[ident.Name] = true
							}
						}
					}
				}
			}
		case *ast.RangeStmt:
			if node.Tok == token.DEFINE {
				if ident, ok := node.Key.(*ast.Ident); ok && ident.Name != "_" {
					locals[ident.Name] = true
				}
				if ident, ok := node.Value.(*ast.Ident); ok && ident.Name != "_" {
					locals[ident.Name] = true
				}
			}
		}
		return true
	})

	return locals
}

func authRootIdent(expr ast.Expr) *ast.Ident {
	for {
		switch e := expr.(type) {
		case *ast.Ident:
			return e
		case *ast.SelectorExpr:
			expr = e.X
		case *ast.IndexExpr:
			expr = e.X
		case *ast.StarExpr:
			expr = e.X
		case *ast.ParenExpr:
			expr = e.X
		default:
			return nil
		}
	}
}

func authFindStateMutation(body *ast.BlockStmt, pkgVars, localVars, stateMutators map[string]bool) string {
	var reason string
	ast.Inspect(body, func(n ast.Node) bool {
		if reason != "" {
			return false
		}
		switch node := n.(type) {
		case *ast.AssignStmt:
			if node.Tok == token.DEFINE {
				return true
			}
			for _, lhs := range node.Lhs {
				if root := authRootIdent(lhs); root != nil && pkgVars[root.Name] && !localVars[root.Name] {
					reason = fmt.Sprintf("mutates package-level state (%s)", root.Name)
					return false
				}
			}
		case *ast.IncDecStmt:
			if root := authRootIdent(node.X); root != nil && pkgVars[root.Name] && !localVars[root.Name] {
				reason = fmt.Sprintf("mutates package-level state (%s)", root.Name)
				return false
			}
		case *ast.CallExpr:
			switch fn := node.Fun.(type) {
			case *ast.SelectorExpr:
				if authMutatingMethods[fn.Sel.Name] {
					reason = fmt.Sprintf("calls %s()", fn.Sel.Name)
					return false
				}
			case *ast.Ident:
				if fn.Name == "SendCoins" || fn.Name == "IssueCoins" || fn.Name == "BurnCoins" {
					reason = fmt.Sprintf("calls %s()", fn.Name)
					return false
				}
				if fn.Name == "delete" && len(node.Args) >= 1 {
					if root := authRootIdent(node.Args[0]); root != nil && pkgVars[root.Name] && !localVars[root.Name] {
						reason = fmt.Sprintf("deletes from package-level map (%s)", root.Name)
						return false
					}
				}
				if stateMutators != nil && stateMutators[fn.Name] && !localVars[fn.Name] {
					reason = fmt.Sprintf("mutates package-level state via %s()", fn.Name)
					return false
				}
			}
		}
		return true
	})
	return reason
}

func authCollectCallerHelpers(file *ast.File) map[string]bool {
	helpers := make(map[string]bool)
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || fn.Body == nil {
			continue
		}
		if authHasCallerCheck(fn.Body, nil) {
			helpers[fn.Name.Name] = true
		}
	}
	return helpers
}

func authHasCallerCheck(body *ast.BlockStmt, helpers map[string]bool) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		switch node := n.(type) {
		case *ast.CallExpr:
			if ident, ok := node.Fun.(*ast.Ident); ok && helpers != nil && helpers[ident.Name] {
				found = true
				return false
			}
		case *ast.Ident:
			lower := strings.ToLower(node.Name)
			for _, kw := range authCheckKeywords {
				if strings.Contains(lower, kw) {
					found = true
					return false
				}
			}
		case *ast.SelectorExpr:
			lowerSel := strings.ToLower(node.Sel.Name)
			for _, kw := range authCheckKeywords {
				if strings.Contains(lowerSel, kw) {
					found = true
					return false
				}
			}
		case *ast.BinaryExpr:
			if node.Op == token.EQL || node.Op == token.NEQ {
				if authExprMentionsCaller(node.X) || authExprMentionsCaller(node.Y) {
					found = true
					return false
				}
			}
		}
		return true
	})
	return found
}

func authExprMentionsCaller(expr ast.Expr) bool {
	ident := authRootIdent(expr)
	if ident == nil {
		return false
	}
	lower := strings.ToLower(ident.Name)
	return lower == "caller" || strings.Contains(lower, "caller")
}

// -----------------------------------------------------------------------------
// AEG002: cur realm / crossing() misuse in Gno 0.9+ realms
// -----------------------------------------------------------------------------

type gno002Rule struct{}

func (r *gno002Rule) Meta() analyzer.RuleMetadata {
	return analyzer.RuleMetadata{
		ID:          "AEG002",
		Title:       "Invalid cur realm / crossing() usage",
		Category:    "realm-crossing",
		Severity:    analyzer.SeverityHigh,
		Description: "Detects Gno 0.9+ realm crossing violations: calling crossing() without a 'cur realm' parameter, calling crossing() multiple times or not as the first statement, or calling PreviousRealm() from a non-crossing helper without passing 'cur realm' in a crossing-enabled realm.",
		Suggestion:  "Declare 'cur realm' as the first parameter of crossing functions and call 'crossing()' once as the very first statement. Pass 'cur realm' to non-crossing helpers that inspect PreviousRealm().",
	}
}

func (r *gno002Rule) Check(ctx *analyzer.FileContext) []analyzer.Finding {
	if !ctx.IsRealm || ctx.AST == nil {
		return nil
	}

	meta := r.Meta()
	fileUsesCurRealm := authFileUsesRealmParam(ctx.AST)
	var findings []analyzer.Finding

	for _, decl := range ctx.AST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}

		hasRealm := authFuncHasRealmParam(fn)
		crossingCalls := authFindCrossingCalls(fn.Body)

		if len(crossingCalls) > 0 {
			if !hasRealm {
				msg := fmt.Sprintf("function %q calls crossing() without a 'cur realm' parameter", fn.Name.Name)
				findings = append(findings, ctx.NewFinding(meta, fn, msg))
			}

			// Check that the first crossing() call is the first statement of the function body.
			firstIsCrossing := false
			if len(fn.Body.List) > 0 {
				if es, ok := fn.Body.List[0].(*ast.ExprStmt); ok && es.X == crossingCalls[0] {
					firstIsCrossing = true
				}
			}
			if !firstIsCrossing {
				msg := fmt.Sprintf("crossing() must be the first statement in function %q", fn.Name.Name)
				findings = append(findings, ctx.NewFinding(meta, crossingCalls[0], msg))
			}

			// Flag any duplicate crossing() calls.
			for _, extra := range crossingCalls[1:] {
				msg := fmt.Sprintf("crossing() called multiple times in function %q; it may only be called once", fn.Name.Name)
				findings = append(findings, ctx.NewFinding(meta, extra, msg))
			}
		} else if fileUsesCurRealm && !hasRealm && fn.Name.Name != "init" && fn.Name.Name != "Render" {
			// Non-crossing helper calling PreviousRealm() without accepting cur realm.
			prevCalls := authFindPreviousRealmCalls(fn.Body)
			for _, call := range prevCalls {
				msg := fmt.Sprintf("non-crossing function %q calls PreviousRealm() without taking 'cur realm' in a crossing-enabled realm", fn.Name.Name)
				findings = append(findings, ctx.NewFinding(meta, call, msg))
			}
		}
	}

	return findings
}

func authFileUsesRealmParam(file *ast.File) bool {
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if ok && authFuncHasRealmParam(fn) {
			return true
		}
	}
	return false
}

func authFuncHasRealmParam(fn *ast.FuncDecl) bool {
	if fn.Type == nil || fn.Type.Params == nil {
		return false
	}
	for _, field := range fn.Type.Params.List {
		if ident, ok := field.Type.(*ast.Ident); ok && ident.Name == "realm" {
			return true
		}
	}
	return false
}

func authFindCrossingCalls(body *ast.BlockStmt) []*ast.CallExpr {
	var calls []*ast.CallExpr
	ast.Inspect(body, func(n ast.Node) bool {
		if _, isLit := n.(*ast.FuncLit); isLit {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if ident, ok := call.Fun.(*ast.Ident); ok && ident.Name == "crossing" && len(call.Args) == 0 {
			calls = append(calls, call)
		}
		return true
	})
	return calls
}

func authFindPreviousRealmCalls(body *ast.BlockStmt) []*ast.CallExpr {
	var calls []*ast.CallExpr
	ast.Inspect(body, func(n ast.Node) bool {
		if _, isLit := n.(*ast.FuncLit); isLit {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "PreviousRealm" {
			calls = append(calls, call)
		}
		return true
	})
	return calls
}

// -----------------------------------------------------------------------------
// AEG003: OriginCaller() used for authorization (tx.origin phishing bug)
// -----------------------------------------------------------------------------

type gno003Rule struct{}

func (r *gno003Rule) Meta() analyzer.RuleMetadata {
	return analyzer.RuleMetadata{
		ID:          "AEG003",
		Title:       "OriginCaller() used for authorization (tx.origin phishing)",
		Category:    "access-control",
		Severity:    analyzer.SeverityCritical,
		Description: "OriginCaller() returns the original transaction signer (analogous to Solidity's tx.origin). Using it for authorization allows a malicious intermediary realm to phish a privileged user and impersonate them.",
		Suggestion:  "Replace OriginCaller() with runtime.PreviousRealm().Address() (or std.PreviousRealm().Addr()) for all authorization checks.",
	}
}

var authOriginSinkKeywords = []string{
	"ownable",
	"assert",
	"admin",
	"owner",
	"hasrole",
	"authorized",
}

var authPrivilegedIdentKeywords = []string{
	"admin",
	"owner",
	"gov",
	"dao",
	"auth",
	"operator",
	"minter",
	"treasury",
	"controller",
	"manager",
	"founder",
	"creator",
	"super",
	"root",
}

func (r *gno003Rule) Check(ctx *analyzer.FileContext) []analyzer.Finding {
	if ctx.AST == nil {
		return nil
	}

	meta := r.Meta()
	pkgVars := authCollectPackageVars(ctx.AST)
	var findings []analyzer.Finding

	for _, decl := range ctx.AST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}

		tainted := make(map[string]bool)
		reported := make(map[token.Pos]bool)

		addFinding := func(node ast.Node, detail string) {
			if reported[node.Pos()] {
				return
			}
			reported[node.Pos()] = true
			msg := fmt.Sprintf("%s; OriginCaller() behaves like Solidity's tx.origin and is vulnerable to phishing via malicious intermediary realms — use runtime.PreviousRealm().Address() (or std.PreviousRealm().Addr()) instead", detail)
			findings = append(findings, ctx.NewFinding(meta, node, msg))
		}

		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.AssignStmt:
				for i, rhs := range node.Rhs {
					if authExprContainsOriginCaller(rhs) && i < len(node.Lhs) {
						if ident, ok := node.Lhs[i].(*ast.Ident); ok && ident.Name != "_" {
							tainted[ident.Name] = true
						}
					}
				}
			case *ast.ValueSpec:
				for i, val := range node.Values {
					if authExprContainsOriginCaller(val) && i < len(node.Names) {
						if node.Names[i].Name != "_" {
							tainted[node.Names[i].Name] = true
						}
					}
				}
			case *ast.BinaryExpr:
				if node.Op != token.EQL && node.Op != token.NEQ {
					return true
				}
				leftDirect := authExprContainsOriginCaller(node.X)
				rightDirect := authExprContainsOriginCaller(node.Y)
				if leftDirect || rightDirect {
					other := node.Y
					if rightDirect {
						other = node.X
					}
					if !authIsEmptyStringLit(other) {
						addFinding(node, "OriginCaller() used directly in equality/inequality authorization check")
					}
					return true
				}

				leftTainted := authExprUsesTaintedVar(node.X, tainted)
				rightTainted := authExprUsesTaintedVar(node.Y, tainted)
				if leftTainted && authIsPrivilegedTarget(node.Y, pkgVars) {
					addFinding(node, "variable derived from OriginCaller() compared against privileged address")
				} else if rightTainted && authIsPrivilegedTarget(node.X, pkgVars) {
					addFinding(node, "variable derived from OriginCaller() compared against privileged address")
				}
			case *ast.CallExpr:
				if !authIsOriginAuthSink(node.Fun) {
					return true
				}
				for _, arg := range node.Args {
					if authExprContainsOriginCaller(arg) {
						addFinding(node, "OriginCaller() passed to authorization check")
						break
					}
					if authExprUsesTaintedVar(arg, tainted) {
						addFinding(node, "variable derived from OriginCaller() passed to authorization check")
						break
					}
				}
			}
			return true
		})
	}

	return findings
}

func authIsOriginCallerCall(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	return sel.Sel.Name == "OriginCaller"
}

func authExprContainsOriginCaller(expr ast.Expr) bool {
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		if found {
			return false
		}
		if call, ok := n.(*ast.CallExpr); ok && authIsOriginCallerCall(call) {
			found = true
			return false
		}
		return true
	})
	return found
}

func authExprUsesTaintedVar(expr ast.Expr, tainted map[string]bool) bool {
	if len(tainted) == 0 {
		return false
	}
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		if found {
			return false
		}
		if ident, ok := n.(*ast.Ident); ok && tainted[ident.Name] {
			found = true
			return false
		}
		return true
	})
	return found
}

func authIsEmptyStringLit(expr ast.Expr) bool {
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return false
	}
	val, err := strconv.Unquote(lit.Value)
	return err == nil && val == ""
}

func authIsPrivilegedTarget(expr ast.Expr, pkgVars map[string]bool) bool {
	if authIsEmptyStringLit(expr) {
		return false
	}
	matched := false
	ast.Inspect(expr, func(n ast.Node) bool {
		if matched {
			return false
		}
		ident, ok := n.(*ast.Ident)
		if !ok {
			return true
		}
		if pkgVars[ident.Name] {
			matched = true
			return false
		}
		lower := strings.ToLower(ident.Name)
		for _, kw := range authPrivilegedIdentKeywords {
			if strings.Contains(lower, kw) {
				matched = true
				return false
			}
		}
		return true
	})
	return matched
}

func authIsOriginAuthSink(fun ast.Expr) bool {
	checkName := func(s string) bool {
		lower := strings.ToLower(s)
		for _, kw := range authOriginSinkKeywords {
			if strings.Contains(lower, kw) {
				return true
			}
		}
		return false
	}
	switch f := fun.(type) {
	case *ast.Ident:
		return checkName(f.Name)
	case *ast.SelectorExpr:
		if checkName(f.Sel.Name) {
			return true
		}
		if root := authRootIdent(f.X); root != nil && checkName(root.Name) {
			return true
		}
	}
	return false
}

// -----------------------------------------------------------------------------
// AEG004: Hardcoded Bech32 g1... address in realm logic
// -----------------------------------------------------------------------------

type gno004Rule struct{}

func (r *gno004Rule) Meta() analyzer.RuleMetadata {
	return analyzer.RuleMetadata{
		ID:          "AEG004",
		Title:       "Hardcoded Bech32 address in realm logic",
		Category:    "access-control",
		Severity:    analyzer.SeverityMedium,
		Description: "Hardcoded Gno Bech32 (g1...) addresses couple realm logic to static keys, making key rotation, testing, and multi-network deployment error-prone.",
		Suggestion:  "Make addresses configurable via an init/constructor parameter or manage privileged addresses through Ownable or DAO governance.",
	}
}

func (r *gno004Rule) Check(ctx *analyzer.FileContext) []analyzer.Finding {
	if ctx.IsTest || ctx.AST == nil {
		return nil
	}

	meta := r.Meta()
	var findings []analyzer.Finding

	ast.Inspect(ctx.AST, func(n ast.Node) bool {
		if _, isImport := n.(*ast.ImportSpec); isImport {
			return false
		}
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		val, err := strconv.Unquote(lit.Value)
		if err != nil {
			return true
		}
		if authIsGnoBech32Address(val) {
			msg := fmt.Sprintf("hardcoded Gno Bech32 address %q in non-test code; configure via init/constructor or Ownable/DAO governance", val)
			findings = append(findings, ctx.NewFinding(meta, lit, msg))
		}
		return true
	})

	return findings
}

func authIsGnoBech32Address(s string) bool {
	if len(s) != 40 || !strings.HasPrefix(s, "g1") {
		return false
	}
	for i := 2; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}
