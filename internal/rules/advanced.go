package rules

import (
	"fmt"
	"go/ast"
	"go/token"
	"strconv"
	"strings"

	"github.com/elangrr/aegis/internal/analyzer"
)

// AdvancedRules returns the advanced static security rules (AEG015..AEG020).
func AdvancedRules() []analyzer.Rule {
	return []analyzer.Rule{
		aeg015AddressValidationRule{},
		aeg016DivBeforeMulRule{},
		aeg017RenderInjectionRule{},
		aeg018UnboundedSliceRule{},
		aeg019RealmShadowingRule{},
		aeg020GRC20AmountRule{},
	}
}

// ---------------------------------------------------------------------------
// AEG015: Missing addr.IsValid() or empty-address check on address parameter
// ---------------------------------------------------------------------------

type aeg015AddressValidationRule struct{}

func (aeg015AddressValidationRule) Meta() analyzer.RuleMetadata {
	return analyzer.RuleMetadata{
		ID:          "AEG015",
		Title:       "Unvalidated Address Parameter",
		Category:    "access-control",
		Severity:    analyzer.SeverityHigh,
		Description: "An `address` parameter is assigned to privileged package-level state, passed to `.Set(...)`, or used in `SendCoins`/`Transfer`/`Mint` without first checking `addr.IsValid()` or verifying it is non-empty.",
		Suggestion:  "Validate address parameters with `if !addr.IsValid() { panic(\"invalid address\") }` (or check `addr == \"\"`) before mutating privileged state or transferring value.",
	}
}

var advAddressTransferSinks = map[string]bool{
	"SendCoins":    true,
	"Transfer":     true,
	"TransferFrom": true,
	"Mint":         true,
}

func (r aeg015AddressValidationRule) Check(ctx *analyzer.FileContext) []analyzer.Finding {
	if ctx.AST == nil || ctx.IsTest {
		return nil
	}

	pkgVars := authCollectPackageVars(ctx.AST)
	if ctx.Package != nil {
		for k, v := range ctx.Package.PackageVars {
			if v {
				pkgVars[k] = true
			}
		}
	}

	meta := r.Meta()
	var findings []analyzer.Finding

	for _, decl := range ctx.AST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}

		addrParams := advCollectAddressParams(fn)
		if len(addrParams) == 0 {
			continue
		}

		localVars := authCollectLocalVars(fn)
		for _, paramName := range addrParams {
			if advHasAddressCheck(fn.Body, paramName) {
				continue
			}

			sinkNode, sinkDesc := advFindAddressSink(fn.Body, paramName, pkgVars, localVars)
			if sinkNode != nil {
				msg := fmt.Sprintf(
					"address parameter %q is %s without checking %s.IsValid() or %s == \"\"",
					paramName, sinkDesc, paramName, paramName,
				)
				findings = append(findings, ctx.NewFinding(meta, sinkNode, msg))
			}
		}
	}

	return findings
}

func advCollectAddressParams(fn *ast.FuncDecl) []string {
	if fn.Type == nil || fn.Type.Params == nil {
		return nil
	}
	var params []string
	for _, field := range fn.Type.Params.List {
		if !advIsAddressType(field.Type) {
			continue
		}
		for _, name := range field.Names {
			if name.Name != "_" {
				params = append(params, name.Name)
			}
		}
	}
	return params
}

func advIsAddressType(expr ast.Expr) bool {
	switch t := expr.(type) {
	case *ast.Ident:
		return t.Name == "address"
	case *ast.SelectorExpr:
		return t.Sel.Name == "Address"
	}
	return false
}

func advHasAddressCheck(body *ast.BlockStmt, paramName string) bool {
	checked := false
	ast.Inspect(body, func(n ast.Node) bool {
		if checked {
			return false
		}
		switch node := n.(type) {
		case *ast.CallExpr:
			switch fun := node.Fun.(type) {
			case *ast.SelectorExpr:
				// addr.IsValid()
				if fun.Sel.Name == "IsValid" && advExprIsIdent(fun.X, paramName) {
					checked = true
					return false
				}
				// helper.ValidateAddr(addr), assertValidAddress(addr), etc.
				if advIsValidationName(fun.Sel.Name) {
					for _, arg := range node.Args {
						if advExprMentionsIdent(arg, paramName) {
							checked = true
							return false
						}
					}
				}
			case *ast.Ident:
				if fun.Name == "len" && len(node.Args) == 1 && advExprMentionsIdent(node.Args[0], paramName) {
					checked = true
					return false
				}
				if advIsValidationName(fun.Name) {
					for _, arg := range node.Args {
						if advExprMentionsIdent(arg, paramName) {
							checked = true
							return false
						}
					}
				}
			}
		case *ast.BinaryExpr:
			if node.Op == token.EQL || node.Op == token.NEQ {
				if (advIsAddrOrString(node.X, paramName) && advIsEmptyAddrExpr(node.Y)) ||
					(advIsAddrOrString(node.Y, paramName) && advIsEmptyAddrExpr(node.X)) {
					checked = true
					return false
				}
			}
		}
		return true
	})
	return checked
}

func advIsValidationName(name string) bool {
	lower := strings.ToLower(name)
	return strings.Contains(lower, "valid") ||
		strings.Contains(lower, "check") ||
		strings.Contains(lower, "verify") ||
		strings.Contains(lower, "assert")
}

func advIsAddrOrString(expr ast.Expr, paramName string) bool {
	expr = advUnwrapParen(expr)
	if advExprIsIdent(expr, paramName) {
		return true
	}
	// addr.String() or string(addr)
	if call, ok := expr.(*ast.CallExpr); ok {
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "String" && len(call.Args) == 0 {
			return advExprIsIdent(sel.X, paramName)
		}
		if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "string" && len(call.Args) == 1 {
			return advExprIsIdent(call.Args[0], paramName)
		}
	}
	return false
}

func advIsEmptyAddrExpr(expr ast.Expr) bool {
	expr = advUnwrapParen(expr)
	if authIsEmptyStringLit(expr) {
		return true
	}
	// address("") or std.Address("")
	if call, ok := expr.(*ast.CallExpr); ok && len(call.Args) == 1 && authIsEmptyStringLit(call.Args[0]) {
		return advIsAddressType(call.Fun)
	}
	return false
}

func advFindAddressSink(body *ast.BlockStmt, paramName string, pkgVars, localVars map[string]bool) (ast.Node, string) {
	var sinkNode ast.Node
	var sinkDesc string

	ast.Inspect(body, func(n ast.Node) bool {
		if sinkNode != nil {
			return false
		}
		switch node := n.(type) {
		case *ast.AssignStmt:
			if node.Tok == token.DEFINE {
				return true
			}
			for i, lhs := range node.Lhs {
				root := authRootIdent(lhs)
				if root == nil || !pkgVars[root.Name] || localVars[root.Name] {
					continue
				}
				if i < len(node.Rhs) && advExprMentionsIdent(node.Rhs[i], paramName) {
					sinkNode = node
					sinkDesc = fmt.Sprintf("assigned to package-level state %q", root.Name)
					return false
				}
			}
		case *ast.CallExpr:
			switch fun := node.Fun.(type) {
			case *ast.SelectorExpr:
				if fun.Sel.Name == "Set" {
					for _, arg := range node.Args {
						if advExprMentionsIdent(arg, paramName) {
							sinkNode = node
							sinkDesc = "passed to .Set(...)"
							return false
						}
					}
				}
				if advAddressTransferSinks[fun.Sel.Name] {
					for _, arg := range node.Args {
						if advExprMentionsIdent(arg, paramName) {
							sinkNode = node
							sinkDesc = fmt.Sprintf("passed to %s()", fun.Sel.Name)
							return false
						}
					}
				}
			case *ast.Ident:
				if advAddressTransferSinks[fun.Name] {
					for _, arg := range node.Args {
						if advExprMentionsIdent(arg, paramName) {
							sinkNode = node
							sinkDesc = fmt.Sprintf("passed to %s()", fun.Name)
							return false
						}
					}
				}
			}
		}
		return true
	})

	return sinkNode, sinkDesc
}

// ---------------------------------------------------------------------------
// AEG016: Integer division before multiplication
// ---------------------------------------------------------------------------

type aeg016DivBeforeMulRule struct{}

func (aeg016DivBeforeMulRule) Meta() analyzer.RuleMetadata {
	return analyzer.RuleMetadata{
		ID:          "AEG016",
		Title:       "Integer Division Before Multiplication",
		Category:    "arithmetic",
		Severity:    analyzer.SeverityMedium,
		Description: "Detects integer division performed before multiplication (`(a / b) * c` or `a / b * c`), which causes truncation and precision loss in fee, reward, or share calculations.",
		Suggestion:  "Reorder arithmetic to multiply before dividing (e.g. `(a * c) / b`) while ensuring intermediate products cannot overflow.",
	}
}

func (r aeg016DivBeforeMulRule) Check(ctx *analyzer.FileContext) []analyzer.Finding {
	if ctx.AST == nil || ctx.IsTest {
		return nil
	}

	pkgFloatVars := advCollectPkgFloatVars(ctx.AST)
	meta := r.Meta()
	var findings []analyzer.Finding

	for _, decl := range ctx.AST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}

		floatVars := make(map[string]bool, len(pkgFloatVars))
		for k, v := range pkgFloatVars {
			floatVars[k] = v
		}
		advCollectFuncFloatVars(fn, floatVars)

		ast.Inspect(fn.Body, func(n ast.Node) bool {
			bin, ok := n.(*ast.BinaryExpr)
			if !ok || bin.Op != token.MUL {
				return true
			}

			left := advUnwrapParen(bin.X)
			right := advUnwrapParen(bin.Y)

			leftDiv, okL := left.(*ast.BinaryExpr)
			rightDiv, okR := right.(*ast.BinaryExpr)
			isDivBeforeMul := (okL && leftDiv.Op == token.QUO) || (okR && rightDiv.Op == token.QUO)
			if !isDivBeforeMul {
				return true
			}

			if advExprIsFloat(bin, floatVars) {
				return true
			}

			msg := "integer division before multiplication causes precision loss due to truncation; multiply before dividing"
			findings = append(findings, ctx.NewFinding(meta, bin, msg))
			return true
		})
	}

	return findings
}

func advCollectPkgFloatVars(file *ast.File) map[string]bool {
	floats := make(map[string]bool)
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || (gd.Tok != token.VAR && gd.Tok != token.CONST) {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			if advIsFloatType(vs.Type) {
				for _, name := range vs.Names {
					floats[name.Name] = true
				}
				continue
			}
			for i, val := range vs.Values {
				if i < len(vs.Names) && advExprIsFloat(val, floats) {
					floats[vs.Names[i].Name] = true
				}
			}
		}
	}
	return floats
}

func advCollectFuncFloatVars(fn *ast.FuncDecl, floats map[string]bool) {
	if fn.Type != nil && fn.Type.Params != nil {
		for _, field := range fn.Type.Params.List {
			if advIsFloatType(field.Type) {
				for _, name := range field.Names {
					floats[name.Name] = true
				}
			}
		}
	}
	if fn.Body == nil {
		return
	}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.ValueSpec:
			if advIsFloatType(node.Type) {
				for _, name := range node.Names {
					floats[name.Name] = true
				}
				return true
			}
			for i, val := range node.Values {
				if i < len(node.Names) && advExprIsFloat(val, floats) {
					floats[node.Names[i].Name] = true
				}
			}
		case *ast.AssignStmt:
			if len(node.Lhs) == len(node.Rhs) {
				for i, rhs := range node.Rhs {
					if id, ok := node.Lhs[i].(*ast.Ident); ok && advExprIsFloat(rhs, floats) {
						floats[id.Name] = true
					}
				}
			}
		}
		return true
	})
}

func advIsFloatType(expr ast.Expr) bool {
	if expr == nil {
		return false
	}
	id, ok := expr.(*ast.Ident)
	return ok && (id.Name == "float32" || id.Name == "float64")
}

func advExprIsFloat(expr ast.Expr, floatVars map[string]bool) bool {
	if expr == nil {
		return false
	}
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		if found {
			return false
		}
		switch node := n.(type) {
		case *ast.BasicLit:
			if node.Kind == token.FLOAT {
				found = true
				return false
			}
		case *ast.CallExpr:
			if id, ok := node.Fun.(*ast.Ident); ok && (id.Name == "float32" || id.Name == "float64") {
				found = true
				return false
			}
		case *ast.Ident:
			if floatVars[node.Name] {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

// ---------------------------------------------------------------------------
// AEG017: Potential Markdown/HTML injection in Render()
// ---------------------------------------------------------------------------

type aeg017RenderInjectionRule struct{}

func (aeg017RenderInjectionRule) Meta() analyzer.RuleMetadata {
	return analyzer.RuleMetadata{
		ID:          "AEG017",
		Title:       "Potential Markdown/HTML Injection in Render()",
		Category:    "security",
		Severity:    analyzer.SeverityMedium,
		Description: "Detects raw HTML tags (`<script`, `<iframe`, `<a href=`, `javascript:`, `onerror=`) or unescaped dynamic URLs in Markdown links built via concatenation or `Sprintf` inside `Render()`.",
		Suggestion:  "Avoid embedding raw HTML in `Render()` output and sanitize or validate dynamic URLs (e.g. enforce safe relative realm paths or escape special characters) before inserting them into Markdown links.",
	}
}

var advDangerousHTMLPatterns = []string{
	"<script",
	"<iframe",
	"<a href=",
	"javascript:",
	"onerror=",
}

func (r aeg017RenderInjectionRule) Check(ctx *analyzer.FileContext) []analyzer.Finding {
	if ctx.AST == nil || ctx.IsTest {
		return nil
	}

	meta := r.Meta()
	var findings []analyzer.Finding

	for _, decl := range ctx.AST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || fn.Name.Name != "Render" || fn.Body == nil {
			continue
		}

		reportedLines := make(map[int]bool)
		addFinding := func(node ast.Node, msg string) {
			line, _ := ctx.PositionOf(node.Pos())
			if reportedLines[line] {
				return
			}
			reportedLines[line] = true
			findings = append(findings, ctx.NewFinding(meta, node, msg))
		}

		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.CallExpr:
				if !advIsSprintfCall(node) || len(node.Args) == 0 {
					return true
				}
				fmtStr, ok := advUnquoteStringLit(node.Args[0])
				if !ok {
					return true
				}
				if pat := advMatchDangerousHTML(fmtStr); pat != "" {
					addFinding(node, fmt.Sprintf("Sprintf in Render() embeds raw HTML/script pattern %q", pat))
					return true
				}
				if advHasUnescapedMarkdownURL(fmtStr, node.Args[1:]) {
					addFinding(node, "Sprintf in Render() embeds an unescaped dynamic URL inside a Markdown link")
				}
			case *ast.BinaryExpr:
				if node.Op != token.ADD {
					return true
				}
				if s, ok := advUnquoteStringLit(node.X); ok {
					if pat := advMatchDangerousHTML(s); pat != "" {
						addFinding(node, fmt.Sprintf("string concatenation in Render() embeds raw HTML/script pattern %q", pat))
						return true
					}
					if advEndsWithMarkdownLinkOpen(s) && !advIsStringLit(node.Y) && !advIsSanitizedExpr(node.Y) {
						addFinding(node, "string concatenation in Render() embeds an unescaped dynamic URL inside a Markdown link")
						return true
					}
				}
				if s, ok := advUnquoteStringLit(node.Y); ok {
					if pat := advMatchDangerousHTML(s); pat != "" {
						addFinding(node, fmt.Sprintf("string concatenation in Render() embeds raw HTML/script pattern %q", pat))
						return true
					}
				}
				// Handle chained concatenation: "[" + label + "](" + url
				if rightMost := advRightmostStringLit(node.X); rightMost != "" {
					if advEndsWithMarkdownLinkOpen(rightMost) && !advIsStringLit(node.Y) && !advIsSanitizedExpr(node.Y) {
						addFinding(node, "string concatenation in Render() embeds an unescaped dynamic URL inside a Markdown link")
						return true
					}
				}
			case *ast.BasicLit:
				if node.Kind == token.STRING {
					if s, err := strconv.Unquote(node.Value); err == nil {
						if pat := advMatchDangerousHTML(s); pat != "" {
							addFinding(node, fmt.Sprintf("Render() embeds raw HTML/script pattern %q", pat))
						}
					}
				}
			}
			return true
		})
	}

	return findings
}

func advIsSprintfCall(call *ast.CallExpr) bool {
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		return fun.Name == "Sprintf"
	case *ast.SelectorExpr:
		return fun.Sel.Name == "Sprintf"
	}
	return false
}

func advUnquoteStringLit(expr ast.Expr) (string, bool) {
	lit, ok := advUnwrapParen(expr).(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	val, err := strconv.Unquote(lit.Value)
	if err != nil {
		return "", false
	}
	return val, true
}

func advIsStringLit(expr ast.Expr) bool {
	_, ok := advUnquoteStringLit(expr)
	return ok
}

func advMatchDangerousHTML(s string) string {
	lower := strings.ToLower(s)
	for _, pat := range advDangerousHTMLPatterns {
		if strings.Contains(lower, pat) {
			return pat
		}
	}
	return ""
}

func advEndsWithMarkdownLinkOpen(s string) bool {
	trimmed := strings.TrimRight(s, " \t")
	return strings.HasSuffix(trimmed, "](")
}

func advRightmostStringLit(expr ast.Expr) string {
	expr = advUnwrapParen(expr)
	if s, ok := advUnquoteStringLit(expr); ok {
		return s
	}
	if bin, ok := expr.(*ast.BinaryExpr); ok && bin.Op == token.ADD {
		return advRightmostStringLit(bin.Y)
	}
	return ""
}

// advHasUnescapedMarkdownURL detects format strings where a dynamic format verb
// (%s, %v, %q) appears immediately at the start of a Markdown link target,
// e.g. "[%s](%s)" or "[click](%v)", without a fixed safe prefix like "/r/...".
func advHasUnescapedMarkdownURL(fmtStr string, args []ast.Expr) bool {
	argIdx := 0
	for i := 0; i < len(fmtStr); i++ {
		if fmtStr[i] != '%' {
			continue
		}
		if i+1 < len(fmtStr) && fmtStr[i+1] == '%' {
			i++
			continue
		}
		// Find the verb character after optional flags/width/precision.
		j := i + 1
		for j < len(fmtStr) && !((fmtStr[j] >= 'a' && fmtStr[j] <= 'z') || (fmtStr[j] >= 'A' && fmtStr[j] <= 'Z')) {
			j++
		}
		if j >= len(fmtStr) {
			break
		}
		verb := fmtStr[j]
		if verb == 's' || verb == 'v' || verb == 'q' {
			prefix := strings.TrimRight(fmtStr[:i], " \t")
			if strings.HasSuffix(prefix, "](") {
				if argIdx >= len(args) || !advIsSanitizedExpr(args[argIdx]) {
					return true
				}
			}
		}
		argIdx++
		i = j
	}
	return false
}

func advIsSanitizedExpr(expr ast.Expr) bool {
	call, ok := advUnwrapParen(expr).(*ast.CallExpr)
	if !ok {
		return false
	}
	var name string
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		name = fun.Name
	case *ast.SelectorExpr:
		name = fun.Sel.Name
	}
	lower := strings.ToLower(name)
	return strings.Contains(lower, "escape") || strings.Contains(lower, "sanitize") || strings.Contains(lower, "clean")
}

// ---------------------------------------------------------------------------
// AEG018: Unbounded package-level slice growth
// ---------------------------------------------------------------------------

type aeg018UnboundedSliceRule struct{}

func (aeg018UnboundedSliceRule) Meta() analyzer.RuleMetadata {
	return analyzer.RuleMetadata{
		ID:          "AEG018",
		Title:       "Unbounded Package-Level Slice Growth",
		Category:    "dos",
		Severity:    analyzer.SeverityMedium,
		Description: "An exported realm function appends to a package-level slice without checking `len(...)` against a cap, which can lead to unbounded state growth and out-of-gas DoS.",
		Suggestion:  "Enforce a maximum slice length check (e.g. `if len(items) >= maxItems { panic(\"limit reached\") }`) before appending, or use a bounded/paginated `avl.Tree`.",
	}
}

func (r aeg018UnboundedSliceRule) Check(ctx *analyzer.FileContext) []analyzer.Finding {
	if !ctx.IsRealm || ctx.AST == nil || ctx.IsTest {
		return nil
	}

	pkgVars := authCollectPackageVars(ctx.AST)
	if ctx.Package != nil {
		for k, v := range ctx.Package.PackageVars {
			if v {
				pkgVars[k] = true
			}
		}
	}

	meta := r.Meta()
	var findings []analyzer.Finding

	for _, decl := range ctx.AST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || fn.Body == nil {
			continue
		}
		name := fn.Name.Name
		if !ast.IsExported(name) || name == "init" || name == "Render" {
			continue
		}

		localVars := authCollectLocalVars(fn)
		reportedSlices := make(map[string]bool)

		ast.Inspect(fn.Body, func(n ast.Node) bool {
			assign, ok := n.(*ast.AssignStmt)
			if !ok || assign.Tok != token.ASSIGN {
				return true
			}

			for i, lhs := range assign.Lhs {
				if i >= len(assign.Rhs) {
					break
				}
				root := authRootIdent(lhs)
				if root == nil || !pkgVars[root.Name] || localVars[root.Name] {
					continue
				}

				call, ok := advUnwrapParen(assign.Rhs[i]).(*ast.CallExpr)
				if !ok || len(call.Args) < 2 {
					continue
				}
				fnIdent, ok := call.Fun.(*ast.Ident)
				if !ok || fnIdent.Name != "append" {
					continue
				}

				lhsStr := advExprString(lhs)
				if lhsStr == "" || advExprString(call.Args[0]) != lhsStr {
					continue
				}

				if reportedSlices[lhsStr] {
					continue
				}
				if advHasSliceLenCapCheck(fn.Body, lhsStr) {
					continue
				}

				reportedSlices[lhsStr] = true
				msg := fmt.Sprintf(
					"exported realm function %q appends to package-level slice %q without a len(%s) cap check",
					name, lhsStr, lhsStr,
				)
				findings = append(findings, ctx.NewFinding(meta, assign, msg))
			}
			return true
		})
	}

	return findings
}

func advHasSliceLenCapCheck(body *ast.BlockStmt, sliceExpr string) bool {
	// Track local variables assigned `len(sliceExpr)`.
	lenVars := make(map[string]bool)
	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			if len(node.Lhs) == len(node.Rhs) {
				for i, rhs := range node.Rhs {
					if advIsLenCallOn(rhs, sliceExpr) {
						if id, ok := node.Lhs[i].(*ast.Ident); ok && id.Name != "_" {
							lenVars[id.Name] = true
						}
					}
				}
			}
		case *ast.ValueSpec:
			for i, val := range node.Values {
				if i < len(node.Names) && advIsLenCallOn(val, sliceExpr) {
					lenVars[node.Names[i].Name] = true
				}
			}
		}
		return true
	})

	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		bin, ok := n.(*ast.BinaryExpr)
		if !ok {
			return true
		}
		switch bin.Op {
		case token.LSS, token.LEQ, token.GTR, token.GEQ, token.EQL, token.NEQ:
			if advExprHasLenCheck(bin.X, sliceExpr, lenVars) || advExprHasLenCheck(bin.Y, sliceExpr, lenVars) {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func advIsLenCallOn(expr ast.Expr, targetExpr string) bool {
	call, ok := advUnwrapParen(expr).(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return false
	}
	id, ok := call.Fun.(*ast.Ident)
	return ok && id.Name == "len" && advExprString(call.Args[0]) == targetExpr
}

func advExprHasLenCheck(expr ast.Expr, targetExpr string, lenVars map[string]bool) bool {
	matched := false
	ast.Inspect(expr, func(n ast.Node) bool {
		if matched {
			return false
		}
		if e, ok := n.(ast.Expr); ok && advIsLenCallOn(e, targetExpr) {
			matched = true
			return false
		}
		if id, ok := n.(*ast.Ident); ok && lenVars[id.Name] {
			matched = true
			return false
		}
		return true
	})
	return matched
}

// ---------------------------------------------------------------------------
// AEG019: Shadowing cur (or any realm-typed) parameter in a crossing function
// ---------------------------------------------------------------------------

type aeg019RealmShadowingRule struct{}

func (aeg019RealmShadowingRule) Meta() analyzer.RuleMetadata {
	return analyzer.RuleMetadata{
		ID:          "AEG019",
		Title:       "Shadowing Realm Parameter in Crossing Function",
		Category:    "realm-crossing",
		Severity:    analyzer.SeverityHigh,
		Description: "Detects local declarations (`cur := ...`, `var cur ...`, or `for cur := range ...`) that shadow a `realm`-typed parameter inside a crossing function, which can corrupt realm context and confuse caller checks.",
		Suggestion:  "Rename the local variable so it does not shadow the `realm` parameter (keep `cur` reserved exclusively for the realm context).",
	}
}

func (r aeg019RealmShadowingRule) Check(ctx *analyzer.FileContext) []analyzer.Finding {
	if !ctx.IsRealm || ctx.AST == nil {
		return nil
	}

	meta := r.Meta()
	var findings []analyzer.Finding

	for _, decl := range ctx.AST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}

		realmParams := advCollectRealmParams(fn)
		if len(realmParams) == 0 {
			continue
		}

		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.AssignStmt:
				if node.Tok != token.DEFINE {
					return true
				}
				for _, lhs := range node.Lhs {
					if id, ok := lhs.(*ast.Ident); ok && realmParams[id.Name] {
						msg := fmt.Sprintf("short variable declaration shadows realm parameter %q in function %q", id.Name, fn.Name.Name)
						findings = append(findings, ctx.NewFinding(meta, node, msg))
						break
					}
				}
			case *ast.ValueSpec:
				for _, name := range node.Names {
					if realmParams[name.Name] {
						msg := fmt.Sprintf("var declaration shadows realm parameter %q in function %q", name.Name, fn.Name.Name)
						findings = append(findings, ctx.NewFinding(meta, node, msg))
						break
					}
				}
			case *ast.RangeStmt:
				if node.Tok != token.DEFINE {
					return true
				}
				if id, ok := node.Key.(*ast.Ident); ok && realmParams[id.Name] {
					msg := fmt.Sprintf("range loop variable shadows realm parameter %q in function %q", id.Name, fn.Name.Name)
					findings = append(findings, ctx.NewFinding(meta, node, msg))
				} else if id, ok := node.Value.(*ast.Ident); ok && realmParams[id.Name] {
					msg := fmt.Sprintf("range loop variable shadows realm parameter %q in function %q", id.Name, fn.Name.Name)
					findings = append(findings, ctx.NewFinding(meta, node, msg))
				}
			}
			return true
		})
	}

	return findings
}

func advCollectRealmParams(fn *ast.FuncDecl) map[string]bool {
	params := make(map[string]bool)
	if fn.Type == nil || fn.Type.Params == nil {
		return params
	}
	for _, field := range fn.Type.Params.List {
		if id, ok := field.Type.(*ast.Ident); ok && id.Name == "realm" {
			for _, name := range field.Names {
				if name.Name != "_" {
					params[name.Name] = true
				}
			}
		}
	}
	return params
}

// ---------------------------------------------------------------------------
// AEG020: Missing positive/non-negative check on GRC20 amount parameter
// ---------------------------------------------------------------------------

type aeg020GRC20AmountRule struct{}

func (aeg020GRC20AmountRule) Meta() analyzer.RuleMetadata {
	return analyzer.RuleMetadata{
		ID:          "AEG020",
		Title:       "Unchecked GRC20 Token Amount Parameter",
		Category:    "value-transfer",
		Severity:    analyzer.SeverityHigh,
		Description: "Detects GRC20 `Transfer`, `TransferFrom`, `Mint`, `Burn`, or `Approve` calls where the amount argument is a function parameter that has no `<= 0` / `< 0` / `> 0` validation in the enclosing function.",
		Suggestion:  "Validate that the amount parameter is positive (e.g. `if amount <= 0 { panic(\"amount must be positive\") }`) before calling GRC20 token operations.",
	}
}

var advGRC20AmountMethods = map[string]int{
	"Transfer":     2,
	"TransferFrom": 3,
	"Mint":         2,
	"Burn":         1,
	"Approve":      2,
}

func (r aeg020GRC20AmountRule) Check(ctx *analyzer.FileContext) []analyzer.Finding {
	if ctx.AST == nil || ctx.IsTest {
		return nil
	}

	meta := r.Meta()
	var findings []analyzer.Finding

	for _, decl := range ctx.AST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}

		numParams := advCollectNumericParams(fn)
		if len(numParams) == 0 {
			continue
		}

		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}

			var methodName string
			switch fun := call.Fun.(type) {
			case *ast.Ident:
				methodName = fun.Name
			case *ast.SelectorExpr:
				methodName = fun.Sel.Name
			default:
				return true
			}

			minArgs, isGRC20 := advGRC20AmountMethods[methodName]
			if !isGRC20 || len(call.Args) < minArgs {
				return true
			}

			amountArg := advUnwrapNumericConv(call.Args[len(call.Args)-1])
			ident, ok := amountArg.(*ast.Ident)
			if !ok || !numParams[ident.Name] {
				return true
			}

			if advHasPositiveAmountCheck(fn.Body, ident.Name) {
				return true
			}

			msg := fmt.Sprintf(
				"GRC20 %s() called with unvalidated amount parameter %q; add a positive/non-negative check (e.g. %s <= 0)",
				methodName, ident.Name, ident.Name,
			)
			findings = append(findings, ctx.NewFinding(meta, call, msg))
			return true
		})
	}

	return findings
}

func advCollectNumericParams(fn *ast.FuncDecl) map[string]bool {
	params := make(map[string]bool)
	if fn.Type == nil || fn.Type.Params == nil {
		return params
	}
	for _, field := range fn.Type.Params.List {
		if !advIsNumericType(field.Type) {
			continue
		}
		for _, name := range field.Names {
			if name.Name != "_" {
				params[name.Name] = true
			}
		}
	}
	return params
}

func advIsNumericType(expr ast.Expr) bool {
	switch t := expr.(type) {
	case *ast.Ident:
		switch t.Name {
		case "int", "int8", "int16", "int32", "int64",
			"uint", "uint8", "uint16", "uint32", "uint64", "uintptr":
			return true
		}
	case *ast.StarExpr:
		return advIsNumericType(t.X)
	case *ast.SelectorExpr:
		return t.Sel.Name == "Uint" || t.Sel.Name == "Int"
	}
	return false
}

func advUnwrapNumericConv(expr ast.Expr) ast.Expr {
	for {
		expr = advUnwrapParen(expr)
		call, ok := expr.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 {
			return expr
		}
		if advIsNumericType(call.Fun) {
			expr = call.Args[0]
			continue
		}
		return expr
	}
}

func advHasPositiveAmountCheck(body *ast.BlockStmt, paramName string) bool {
	checked := false
	ast.Inspect(body, func(n ast.Node) bool {
		if checked {
			return false
		}
		bin, ok := n.(*ast.BinaryExpr)
		if !ok {
			return true
		}
		switch bin.Op {
		case token.LEQ, token.LSS, token.GTR, token.GEQ, token.EQL, token.NEQ:
			leftIsParam := advExprIsParamIdent(bin.X, paramName)
			rightIsParam := advExprIsParamIdent(bin.Y, paramName)
			if leftIsParam && advIsZeroOrOneIntLit(bin.Y) {
				checked = true
				return false
			}
			if rightIsParam && advIsZeroOrOneIntLit(bin.X) {
				checked = true
				return false
			}
		}
		return true
	})
	return checked
}

func advExprIsParamIdent(expr ast.Expr, paramName string) bool {
	id, ok := advUnwrapNumericConv(expr).(*ast.Ident)
	return ok && id.Name == paramName
}

func advIsZeroOrOneIntLit(expr ast.Expr) bool {
	lit, ok := advUnwrapParen(expr).(*ast.BasicLit)
	if !ok || lit.Kind != token.INT {
		return false
	}
	val, err := strconv.ParseInt(lit.Value, 0, 64)
	return err == nil && (val == 0 || val == 1)
}

// ---------------------------------------------------------------------------
// Shared AST helpers for advanced rules
// ---------------------------------------------------------------------------

func advUnwrapParen(expr ast.Expr) ast.Expr {
	for {
		p, ok := expr.(*ast.ParenExpr)
		if !ok {
			return expr
		}
		expr = p.X
	}
}

func advExprIsIdent(expr ast.Expr, name string) bool {
	id, ok := advUnwrapParen(expr).(*ast.Ident)
	return ok && id.Name == name
}

func advExprMentionsIdent(expr ast.Expr, name string) bool {
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		if found {
			return false
		}
		if id, ok := n.(*ast.Ident); ok && id.Name == name {
			found = true
			return false
		}
		return true
	})
	return found
}

func advExprString(expr ast.Expr) string {
	switch e := advUnwrapParen(expr).(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		left := advExprString(e.X)
		if left == "" {
			return ""
		}
		return left + "." + e.Sel.Name
	default:
		return ""
	}
}
