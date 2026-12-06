package rules

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"
	"unicode"

	"github.com/elangrr/aegis/internal/analyzer"
)

// SafetyRules returns the determinism and safety static analysis rules (AEG009..AEG014).
func SafetyRules() []analyzer.Rule {
	return []analyzer.Rule{
		gno009IgnoredErrorRule{},
		gno010MapIterationRule{},
		gno011FloatUsageRule{},
		gno012UnsafeInitRule{},
		gno013WeakRandomnessRule{},
		gno014UncheckedIntConvRule{},
	}
}

// ---------------------------------------------------------------------------
// AEG009: Explicitly ignored error return on known fallible calls
// ---------------------------------------------------------------------------

type gno009IgnoredErrorRule struct{}

func (gno009IgnoredErrorRule) Meta() analyzer.RuleMetadata {
	return analyzer.RuleMetadata{
		ID:          "AEG009",
		Title:       "Ignored Error Return",
		Category:    "error-handling",
		Severity:    analyzer.SeverityMedium,
		Description: "Detects assignments that discard the error return value of known fallible calls using the blank identifier `_`.",
		Suggestion:  "Check and handle the returned error (or panic with a descriptive message in realm entrypoints) instead of discarding it with `_`.",
	}
}

var safetyFallibleExactFuncs = map[string]bool{
	"Transfer":      true,
	"TransferFrom":  true,
	"Approve":       true,
	"Mint":          true,
	"Burn":          true,
	"SendCoins":     true,
	"ParseCoins":    true,
	"ParseCoin":     true,
	"DecodeAddress": true,
}

var safetyFalliblePrefixes = []string{
	"Parse",
	"Decode",
	"Unmarshal",
	"Transfer",
	"Validate",
	"Verify",
}

func (r gno009IgnoredErrorRule) Check(ctx *analyzer.FileContext) []analyzer.Finding {
	meta := r.Meta()
	var findings []analyzer.Finding

	ast.Inspect(ctx.AST, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}

		if len(assign.Rhs) == 1 && len(assign.Lhs) >= 1 {
			// Single call on RHS: `_ = call()` or `val, _ := call()`.
			// Only flag when the final LHS target (error position) is `_`.
			if call, ok := assign.Rhs[0].(*ast.CallExpr); ok {
				lastLHS := assign.Lhs[len(assign.Lhs)-1]
				if safetyIsBlankIdent(lastLHS) {
					if name, fallible := safetyIsFallibleCall(ctx, call); fallible {
						findings = append(findings, ctx.NewFinding(
							meta,
							assign,
							fmt.Sprintf("error return from %s() is explicitly discarded with `_`", name),
						))
					}
				}
			}
			return true
		}

		// Parallel assignments: `_, _ = f(), g()`
		if len(assign.Lhs) == len(assign.Rhs) {
			for i, rhs := range assign.Rhs {
				call, ok := rhs.(*ast.CallExpr)
				if !ok || !safetyIsBlankIdent(assign.Lhs[i]) {
					continue
				}
				if name, fallible := safetyIsFallibleCall(ctx, call); fallible {
					findings = append(findings, ctx.NewFinding(
						meta,
						call,
						fmt.Sprintf("error return from %s() is explicitly discarded with `_`", name),
					))
				}
			}
		}
		return true
	})

	return findings
}

func safetyIsBlankIdent(expr ast.Expr) bool {
	id, ok := expr.(*ast.Ident)
	return ok && id.Name == "_"
}

func safetyIsFallibleCall(ctx *analyzer.FileContext, call *ast.CallExpr) (string, bool) {
	var pkgAlias, funcName, display string
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		funcName = fn.Name
		display = fn.Name
	case *ast.SelectorExpr:
		funcName = fn.Sel.Name
		if id, ok := fn.X.(*ast.Ident); ok {
			pkgAlias = id.Name
			display = pkgAlias + "." + funcName
		} else {
			display = funcName
		}
	default:
		return "", false
	}

	// Qualified stdlib fallible calls.
	if pkgAlias != "" {
		impPath := ctx.Imports[pkgAlias]
		isStrconv := pkgAlias == "strconv" || impPath == "strconv"
		if isStrconv {
			switch funcName {
			case "Atoi", "ParseInt", "ParseUint", "ParseFloat":
				return display, true
			}
		}
		isJSON := pkgAlias == "json" || impPath == "encoding/json" || strings.HasSuffix(impPath, "/json")
		if isJSON {
			switch funcName {
			case "Unmarshal", "Marshal":
				return display, true
			}
		}
	}

	// Exact method/function names.
	if safetyFallibleExactFuncs[funcName] {
		return display, true
	}

	// Fallible naming prefixes.
	for _, prefix := range safetyFalliblePrefixes {
		if strings.HasPrefix(funcName, prefix) {
			return display, true
		}
	}

	return "", false
}

// ---------------------------------------------------------------------------
// AEG010: Non-deterministic `for ... range` over a Go map
// ---------------------------------------------------------------------------

type gno010MapIterationRule struct{}

func (gno010MapIterationRule) Meta() analyzer.RuleMetadata {
	return analyzer.RuleMetadata{
		ID:          "AEG010",
		Title:       "Non-Deterministic Map Iteration",
		Category:    "determinism",
		Severity:    analyzer.SeverityHigh,
		Description: "Detects `for ... range` loops over Go maps whose iteration order is non-deterministic and not immediately sorted.",
		Suggestion:  "Use `gno.land/p/demo/avl` (`avl.Tree`) for deterministic ordered iteration, or collect map keys into a slice and sort them before processing.",
	}
}

func (r gno010MapIterationRule) Check(ctx *analyzer.FileContext) []analyzer.Finding {
	meta := r.Meta()
	var findings []analyzer.Finding

	mapTypes := safetyCollectMapTypes(ctx.AST)
	pkgMapVars, mapFields := safetyCollectPkgMaps(ctx.AST, mapTypes)

	for _, decl := range ctx.AST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}

		localMaps := make(map[string]bool, len(pkgMapVars))
		for k, v := range pkgMapVars {
			localMaps[k] = v
		}
		safetyCollectFuncParamMaps(fn.Type, mapTypes, localMaps)
		safetyCollectBodyMaps(fn.Body, mapTypes, localMaps)

		safetyCheckBlockMapRanges(ctx, meta, fn.Body, localMaps, mapFields, mapTypes, &findings)
	}

	return findings
}

func safetyCollectMapTypes(file *ast.File) map[string]bool {
	out := make(map[string]bool)
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.TYPE {
			continue
		}
		for _, spec := range gd.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok {
				continue
			}
			if _, isMap := ts.Type.(*ast.MapType); isMap {
				out[ts.Name.Name] = true
			}
		}
	}
	return out
}

func safetyIsMapTypeExpr(expr ast.Expr, mapTypes map[string]bool) bool {
	if expr == nil {
		return false
	}
	switch t := expr.(type) {
	case *ast.MapType:
		return true
	case *ast.Ident:
		return mapTypes[t.Name]
	}
	return false
}

func safetyIsMapValueExpr(expr ast.Expr, mapTypes map[string]bool) bool {
	if expr == nil {
		return false
	}
	switch e := expr.(type) {
	case *ast.CompositeLit:
		return safetyIsMapTypeExpr(e.Type, mapTypes)
	case *ast.CallExpr:
		if id, ok := e.Fun.(*ast.Ident); ok && id.Name == "make" && len(e.Args) >= 1 {
			return safetyIsMapTypeExpr(e.Args[0], mapTypes)
		}
	}
	return false
}

func safetyCollectPkgMaps(file *ast.File, mapTypes map[string]bool) (map[string]bool, map[string]bool) {
	pkgVars := make(map[string]bool)
	structFields := make(map[string]bool)

	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok {
			continue
		}
		switch gd.Tok {
		case token.VAR:
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				if safetyIsMapTypeExpr(vs.Type, mapTypes) {
					for _, name := range vs.Names {
						pkgVars[name.Name] = true
					}
					continue
				}
				for i, val := range vs.Values {
					if i < len(vs.Names) && safetyIsMapValueExpr(val, mapTypes) {
						pkgVars[vs.Names[i].Name] = true
					}
				}
			}
		case token.TYPE:
			for _, spec := range gd.Specs {
				ts, ok := spec.(*ast.TypeSpec)
				if !ok {
					continue
				}
				st, ok := ts.Type.(*ast.StructType)
				if !ok || st.Fields == nil {
					continue
				}
				for _, field := range st.Fields.List {
					if safetyIsMapTypeExpr(field.Type, mapTypes) {
						for _, name := range field.Names {
							structFields[name.Name] = true
						}
					}
				}
			}
		}
	}

	return pkgVars, structFields
}

func safetyCollectFuncParamMaps(ft *ast.FuncType, mapTypes map[string]bool, localMaps map[string]bool) {
	if ft == nil || ft.Params == nil {
		return
	}
	for _, field := range ft.Params.List {
		if safetyIsMapTypeExpr(field.Type, mapTypes) {
			for _, name := range field.Names {
				localMaps[name.Name] = true
			}
		}
	}
}

func safetyCollectBodyMaps(body *ast.BlockStmt, mapTypes map[string]bool, localMaps map[string]bool) {
	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.ValueSpec:
			if safetyIsMapTypeExpr(node.Type, mapTypes) {
				for _, name := range node.Names {
					localMaps[name.Name] = true
				}
				return true
			}
			for i, val := range node.Values {
				if i < len(node.Names) && safetyIsMapValueExpr(val, mapTypes) {
					localMaps[node.Names[i].Name] = true
				}
			}
		case *ast.AssignStmt:
			if len(node.Lhs) == len(node.Rhs) {
				for i, rhs := range node.Rhs {
					if id, ok := node.Lhs[i].(*ast.Ident); ok && safetyIsMapValueExpr(rhs, mapTypes) {
						localMaps[id.Name] = true
					}
				}
			}
		case *ast.FuncLit:
			safetyCollectFuncParamMaps(node.Type, mapTypes, localMaps)
		}
		return true
	})
}

func safetyIsMapExpr(expr ast.Expr, localMaps, mapFields, mapTypes map[string]bool) (string, bool) {
	switch e := expr.(type) {
	case *ast.Ident:
		if localMaps[e.Name] {
			return e.Name, true
		}
	case *ast.SelectorExpr:
		if mapFields[e.Sel.Name] {
			return safetyExprString(e), true
		}
	case *ast.CompositeLit:
		if safetyIsMapTypeExpr(e.Type, mapTypes) {
			return "map literal", true
		}
	}
	return "", false
}

func safetyCheckBlockMapRanges(
	ctx *analyzer.FileContext,
	meta analyzer.RuleMetadata,
	block *ast.BlockStmt,
	localMaps, mapFields, mapTypes map[string]bool,
	findings *[]analyzer.Finding,
) {
	if block == nil {
		return
	}
	for idx, stmt := range block.List {
		switch s := stmt.(type) {
		case *ast.RangeStmt:
			if mapName, isMap := safetyIsMapExpr(s.X, localMaps, mapFields, mapTypes); isMap {
				if !safetyIsKeyCollectAndSort(s, block.List[idx+1:]) {
					*findings = append(*findings, ctx.NewFinding(
						meta,
						s,
						fmt.Sprintf("non-deterministic iteration over Go map `%s`; map iteration order is not guaranteed across nodes", mapName),
					))
				}
			}
			safetyCheckBlockMapRanges(ctx, meta, s.Body, localMaps, mapFields, mapTypes, findings)
		case *ast.BlockStmt:
			safetyCheckBlockMapRanges(ctx, meta, s, localMaps, mapFields, mapTypes, findings)
		case *ast.IfStmt:
			safetyCheckBlockMapRanges(ctx, meta, s.Body, localMaps, mapFields, mapTypes, findings)
			if s.Else != nil {
				if elseBlock, ok := s.Else.(*ast.BlockStmt); ok {
					safetyCheckBlockMapRanges(ctx, meta, elseBlock, localMaps, mapFields, mapTypes, findings)
				} else if elseIf, ok := s.Else.(*ast.IfStmt); ok {
					safetyCheckBlockMapRanges(ctx, meta, &ast.BlockStmt{List: []ast.Stmt{elseIf}}, localMaps, mapFields, mapTypes, findings)
				}
			}
		case *ast.ForStmt:
			safetyCheckBlockMapRanges(ctx, meta, s.Body, localMaps, mapFields, mapTypes, findings)
		case *ast.SwitchStmt:
			safetyCheckBlockMapRanges(ctx, meta, s.Body, localMaps, mapFields, mapTypes, findings)
		case *ast.TypeSwitchStmt:
			safetyCheckBlockMapRanges(ctx, meta, s.Body, localMaps, mapFields, mapTypes, findings)
		case *ast.CaseClause:
			safetyCheckBlockMapRanges(ctx, meta, &ast.BlockStmt{List: s.Body}, localMaps, mapFields, mapTypes, findings)
		default:
			// Also inspect any nested FuncLit bodies inside other statements.
			ast.Inspect(stmt, func(n ast.Node) bool {
				if fl, ok := n.(*ast.FuncLit); ok && fl.Body != nil {
					safetyCheckBlockMapRanges(ctx, meta, fl.Body, localMaps, mapFields, mapTypes, findings)
					return false
				}
				return true
			})
		}
	}
}

// safetyIsKeyCollectAndSort returns true when a map range loop solely collects
// keys into a local slice (e.g. `keys = append(keys, k)`) and a subsequent
// statement in the same block sorts that slice (e.g. `sort.Strings(keys)`).
func safetyIsKeyCollectAndSort(rs *ast.RangeStmt, following []ast.Stmt) bool {
	if rs.Body == nil || len(rs.Body.List) != 1 {
		return false
	}
	keyIdent, ok := rs.Key.(*ast.Ident)
	if !ok || keyIdent.Name == "_" {
		return false
	}

	assign, ok := rs.Body.List[0].(*ast.AssignStmt)
	if !ok || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
		return false
	}
	targetSlice, ok := assign.Lhs[0].(*ast.Ident)
	if !ok {
		return false
	}
	call, ok := assign.Rhs[0].(*ast.CallExpr)
	if !ok {
		return false
	}
	fnIdent, ok := call.Fun.(*ast.Ident)
	if !ok || fnIdent.Name != "append" || len(call.Args) != 2 {
		return false
	}
	arg0, ok0 := call.Args[0].(*ast.Ident)
	arg1, ok1 := call.Args[1].(*ast.Ident)
	if !ok0 || !ok1 || arg0.Name != targetSlice.Name || arg1.Name != keyIdent.Name {
		return false
	}

	// Verify that a subsequent statement in the same block sorts targetSlice.
	for _, stmt := range following {
		if safetyStmtSortsSlice(stmt, targetSlice.Name) {
			return true
		}
	}
	return false
}

func safetyStmtSortsSlice(stmt ast.Stmt, sliceName string) bool {
	found := false
	ast.Inspect(stmt, func(n ast.Node) bool {
		if found {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pkg, ok := sel.X.(*ast.Ident)
		if !ok || pkg.Name != "sort" {
			return true
		}
		switch sel.Sel.Name {
		case "Strings", "Ints", "Float64s", "Slice", "SliceStable", "Sort":
			for _, arg := range call.Args {
				if safetyExprMentionsIdent(arg, sliceName) {
					found = true
					return false
				}
			}
		}
		return true
	})
	return found
}

func safetyExprMentionsIdent(expr ast.Expr, name string) bool {
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && id.Name == name {
			found = true
			return false
		}
		return true
	})
	return found
}

// ---------------------------------------------------------------------------
// AEG011: Floating-point types or arithmetic in contract logic
// ---------------------------------------------------------------------------

type gno011FloatUsageRule struct{}

func (gno011FloatUsageRule) Meta() analyzer.RuleMetadata {
	return analyzer.RuleMetadata{
		ID:          "AEG011",
		Title:       "Floating-Point Usage in Contract",
		Category:    "determinism",
		Severity:    analyzer.SeverityMedium,
		Description: "Detects `float32`/`float64` types, conversions, or floating-point arithmetic in non-test Gno smart contract files.",
		Suggestion:  "Use fixed-point integer arithmetic (e.g. basis points with `int64`/`uint64`) or `math/big` / `uint256` instead of floating-point numbers to avoid precision loss and rounding exploits.",
	}
}

func (r gno011FloatUsageRule) Check(ctx *analyzer.FileContext) []analyzer.Finding {
	if ctx.IsTest {
		return nil
	}
	meta := r.Meta()
	var findings []analyzer.Finding
	reportedLines := make(map[int]bool)

	addFinding := func(node ast.Node, msg string) {
		line, _ := ctx.PositionOf(node.Pos())
		if reportedLines[line] {
			return
		}
		reportedLines[line] = true
		findings = append(findings, ctx.NewFinding(meta, node, msg))
	}

	ast.Inspect(ctx.AST, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			if id, ok := node.Fun.(*ast.Ident); ok && (id.Name == "float32" || id.Name == "float64") {
				addFinding(node, fmt.Sprintf("floating-point conversion `%s(...)` in contract logic; financial/accounting logic should use fixed-point integers or math/big / uint256", id.Name))
			}
		case *ast.ValueSpec:
			if ft := safetyFindFloatTypeIdent(node.Type); ft != "" {
				addFinding(node, fmt.Sprintf("floating-point type `%s` declared in contract logic; use fixed-point integers or math/big / uint256", ft))
			}
		case *ast.Field:
			if ft := safetyFindFloatTypeIdent(node.Type); ft != "" {
				addFinding(node, fmt.Sprintf("floating-point type `%s` used in contract signature or struct; use fixed-point integers or math/big / uint256", ft))
			}
		case *ast.TypeSpec:
			if ft := safetyFindFloatTypeIdent(node.Type); ft != "" {
				addFinding(node, fmt.Sprintf("floating-point type `%s` used in type definition; use fixed-point integers or math/big / uint256", ft))
			}
		case *ast.ArrayType:
			if ft := safetyFindFloatTypeIdent(node.Elt); ft != "" {
				addFinding(node, fmt.Sprintf("floating-point slice/array element type `%s` in contract logic; use fixed-point integers or math/big / uint256", ft))
			}
		case *ast.MapType:
			if ft := safetyFindFloatTypeIdent(node.Key); ft != "" {
				addFinding(node, fmt.Sprintf("floating-point map key type `%s` in contract logic; use fixed-point integers or math/big / uint256", ft))
			} else if ft := safetyFindFloatTypeIdent(node.Value); ft != "" {
				addFinding(node, fmt.Sprintf("floating-point map value type `%s` in contract logic; use fixed-point integers or math/big / uint256", ft))
			}
		case *ast.BinaryExpr:
			switch node.Op {
			case token.ADD, token.SUB, token.MUL, token.QUO:
				if safetyIsFloatLit(node.X) || safetyIsFloatLit(node.Y) {
					addFinding(node, "floating-point literal used in arithmetic; financial/accounting logic should use fixed-point integers or math/big / uint256")
				}
			}
		}
		return true
	})

	return findings
}

func safetyFindFloatTypeIdent(expr ast.Expr) string {
	if expr == nil {
		return ""
	}
	var found string
	ast.Inspect(expr, func(n ast.Node) bool {
		if found != "" {
			return false
		}
		if id, ok := n.(*ast.Ident); ok && (id.Name == "float32" || id.Name == "float64") {
			found = id.Name
			return false
		}
		return true
	})
	return found
}

func safetyIsFloatLit(expr ast.Expr) bool {
	if expr == nil {
		return false
	}
	if u, ok := expr.(*ast.UnaryExpr); ok {
		expr = u.X
	}
	lit, ok := expr.(*ast.BasicLit)
	return ok && lit.Kind == token.FLOAT
}

// ---------------------------------------------------------------------------
// AEG012: `init()` calling `panic(...)` or external realms / `SendCoins`
// ---------------------------------------------------------------------------

type gno012UnsafeInitRule struct{}

func (gno012UnsafeInitRule) Meta() analyzer.RuleMetadata {
	return analyzer.RuleMetadata{
		ID:          "AEG012",
		Title:       "Unsafe Operation in init()",
		Category:    "reliability",
		Severity:    analyzer.SeverityMedium,
		Description: "Detects `panic(...)`, `SendCoins`, or external `gno.land/r/...` realm calls inside `init()`, which can brick package deployment.",
		Suggestion:  "Avoid panicking, sending coins, or calling external realms in `init()`. Use safe defaults or an explicit post-deployment initialization function.",
	}
}

func (r gno012UnsafeInitRule) Check(ctx *analyzer.FileContext) []analyzer.Finding {
	meta := r.Meta()
	var findings []analyzer.Finding

	for _, decl := range ctx.AST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || fn.Name.Name != "init" || fn.Body == nil {
			continue
		}

		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}

			switch fun := call.Fun.(type) {
			case *ast.Ident:
				if fun.Name == "panic" {
					findings = append(findings, ctx.NewFinding(
						meta,
						call,
						"`panic(...)` inside `init()` can permanently brick package deployment",
					))
				} else if fun.Name == "SendCoins" {
					findings = append(findings, ctx.NewFinding(
						meta,
						call,
						"`SendCoins(...)` inside `init()` can fail and brick package deployment",
					))
				}
			case *ast.SelectorExpr:
				if fun.Sel.Name == "SendCoins" {
					findings = append(findings, ctx.NewFinding(
						meta,
						call,
						fmt.Sprintf("`%s(...)` inside `init()` can fail and brick package deployment", safetyExprString(fun)),
					))
					return true
				}
				if root := safetyRootIdent(fun.X); root != "" {
					if impPath, ok := ctx.Imports[root]; ok && strings.HasPrefix(impPath, "gno.land/r/") {
						findings = append(findings, ctx.NewFinding(
							meta,
							call,
							fmt.Sprintf("external realm call `%s(...)` (%s) inside `init()` can panic and brick package deployment", safetyExprString(fun), impPath),
						))
					}
				}
			}

			return true
		})
	}

	return findings
}

func safetyRootIdent(expr ast.Expr) string {
	for expr != nil {
		switch e := expr.(type) {
		case *ast.Ident:
			return e.Name
		case *ast.SelectorExpr:
			expr = e.X
		case *ast.CallExpr:
			expr = e.Fun
		case *ast.ParenExpr:
			expr = e.X
		default:
			return ""
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// AEG013: Block height or block timestamp used as a source of randomness
// ---------------------------------------------------------------------------

type gno013WeakRandomnessRule struct{}

func (gno013WeakRandomnessRule) Meta() analyzer.RuleMetadata {
	return analyzer.RuleMetadata{
		ID:          "AEG013",
		Title:       "Predictable On-Chain Randomness",
		Category:    "randomness",
		Severity:    analyzer.SeverityHigh,
		Description: "Detects block height or block timestamp (`time.Now`, `runtime.ChainHeight`, `std.GetHeight`, `std.ChainHeight`) used as a source of randomness.",
		Suggestion:  "Do not derive randomness from block height or timestamp, which validators can influence or predict. Use a commit-reveal scheme or verifiable randomness instead.",
	}
}

var safetyRandomFuncKeywords = []string{
	"rand",
	"random",
	"draw",
	"lottery",
	"raffle",
	"dice",
	"roll",
	"winner",
	"shuffle",
}

func (r gno013WeakRandomnessRule) Check(ctx *analyzer.FileContext) []analyzer.Finding {
	meta := r.Meta()
	var findings []analyzer.Finding

	for _, decl := range ctx.AST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}

		isRandomFunc := safetyFuncNameSuggestsRandomness(fn.Name.Name)
		taintedVars := make(map[string]string) // local var -> source description
		reportedLines := make(map[int]bool)

		addFinding := func(node ast.Node, msg string) {
			line, _ := ctx.PositionOf(node.Pos())
			if reportedLines[line] {
				return
			}
			reportedLines[line] = true
			findings = append(findings, ctx.NewFinding(meta, node, msg))
		}

		// First pass: collect local variables tainted by chain time/height calls.
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.AssignStmt:
				if len(node.Lhs) == len(node.Rhs) {
					for i, rhs := range node.Rhs {
						if src := safetyContainsChainTimeOrHeight(ctx, rhs, taintedVars); src != "" {
							if id, ok := node.Lhs[i].(*ast.Ident); ok && id.Name != "_" {
								taintedVars[id.Name] = src
							}
						}
					}
				}
			case *ast.ValueSpec:
				for i, val := range node.Values {
					if i < len(node.Names) {
						if src := safetyContainsChainTimeOrHeight(ctx, val, taintedVars); src != "" {
							taintedVars[node.Names[i].Name] = src
						}
					}
				}
			}
			return true
		})

		// Second pass: flag modulo usage, rand seeding, or any usage in randomness-named functions.
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.BinaryExpr:
				if node.Op == token.REM {
					if src := safetyContainsChainTimeOrHeight(ctx, node.X, taintedVars); src != "" {
						addFinding(node, fmt.Sprintf("predictable chain value `%s` used in modulo (`%%`) expression as randomness", src))
					} else if src := safetyContainsChainTimeOrHeight(ctx, node.Y, taintedVars); src != "" {
						addFinding(node, fmt.Sprintf("predictable chain value `%s` used in modulo (`%%`) expression as randomness", src))
					}
				}
			case *ast.CallExpr:
				if sel, ok := node.Fun.(*ast.SelectorExpr); ok {
					if sel.Sel.Name == "NewSource" || sel.Sel.Name == "Seed" {
						if pkg, ok := sel.X.(*ast.Ident); ok {
							imp := ctx.Imports[pkg.Name]
							if pkg.Name == "rand" || strings.HasSuffix(imp, "/rand") || imp == "math/rand" {
								for _, arg := range node.Args {
									if src := safetyContainsChainTimeOrHeight(ctx, arg, taintedVars); src != "" {
										addFinding(node, fmt.Sprintf("predictable chain value `%s` passed to `%s.%s(...)`", src, pkg.Name, sel.Sel.Name))
										break
									}
								}
							}
						}
					}
				}
				if isRandomFunc {
					if src := safetyDirectChainTimeOrHeightCall(ctx, node); src != "" {
						addFinding(node, fmt.Sprintf("predictable chain value `%s` used inside randomness-related function `%s`", src, fn.Name.Name))
					}
				}
			}
			return true
		})
	}

	return findings
}

func safetyFuncNameSuggestsRandomness(name string) bool {
	words := safetySplitIdentWords(name)
	for _, w := range words {
		for _, kw := range safetyRandomFuncKeywords {
			if w == kw || strings.HasPrefix(w, kw) {
				return true
			}
		}
	}
	return false
}

func safetyDirectChainTimeOrHeightCall(ctx *analyzer.FileContext, call *ast.CallExpr) string {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	pkg, ok := sel.X.(*ast.Ident)
	if !ok {
		return ""
	}
	imp := ctx.Imports[pkg.Name]
	switch sel.Sel.Name {
	case "Now":
		if pkg.Name == "time" || imp == "time" {
			return pkg.Name + ".Now()"
		}
	case "ChainHeight":
		if pkg.Name == "runtime" || imp == "chain/runtime" || pkg.Name == "std" || imp == "std" {
			return pkg.Name + ".ChainHeight()"
		}
	case "GetHeight":
		if pkg.Name == "std" || imp == "std" {
			return pkg.Name + ".GetHeight()"
		}
	}
	return ""
}

func safetyContainsChainTimeOrHeight(ctx *analyzer.FileContext, expr ast.Expr, tainted map[string]string) string {
	if expr == nil {
		return ""
	}
	var found string
	ast.Inspect(expr, func(n ast.Node) bool {
		if found != "" {
			return false
		}
		switch node := n.(type) {
		case *ast.CallExpr:
			if src := safetyDirectChainTimeOrHeightCall(ctx, node); src != "" {
				found = src
				return false
			}
		case *ast.Ident:
			if src, ok := tainted[node.Name]; ok {
				found = src
				return false
			}
		}
		return true
	})
	return found
}

// ---------------------------------------------------------------------------
// AEG014: Unchecked integer narrowing or sign-changing conversion on amounts
// ---------------------------------------------------------------------------

type gno014UncheckedIntConvRule struct{}

func (gno014UncheckedIntConvRule) Meta() analyzer.RuleMetadata {
	return analyzer.RuleMetadata{
		ID:          "AEG014",
		Title:       "Unchecked Integer Conversion on Amount",
		Category:    "arithmetic",
		Severity:    analyzer.SeverityHigh,
		Description: "Detects integer narrowing or sign-changing conversions (`uint64`, `int64`, `int32`, `uint32`, `int`) on coin/token amount expressions without a bounds check in the enclosing function.",
		Suggestion:  "Add an explicit bounds check (e.g. `if amount < 0 { panic(\"negative amount\") }`) before converting integer types on token or coin amounts.",
	}
}

var safetyIntConvTypes = map[string]bool{
	"uint64": true,
	"int64":  true,
	"int32":  true,
	"uint32": true,
	"int":    true,
}

var safetyAmountKeywords = map[string]bool{
	"balance":  true,
	"balances": true,
	"amount":   true,
	"amounts":  true,
	"fee":      true,
	"fees":     true,
	"price":    true,
	"prices":   true,
	"value":    true,
	"values":   true,
	"supply":   true,
	"stake":    true,
	"stakes":   true,
	"bid":      true,
	"bids":     true,
	"reward":   true,
	"rewards":  true,
}

func (r gno014UncheckedIntConvRule) Check(ctx *analyzer.FileContext) []analyzer.Finding {
	meta := r.Meta()
	var findings []analyzer.Finding

	for _, decl := range ctx.AST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}

		checkedExprs := safetyCollectZeroBoundsChecks(fn.Body)

		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) != 1 {
				return true
			}
			typeIdent, ok := call.Fun.(*ast.Ident)
			if !ok || !safetyIntConvTypes[typeIdent.Name] {
				return true
			}

			arg := safetyUnwrapParen(call.Args[0])
			var leafName string
			switch a := arg.(type) {
			case *ast.Ident:
				leafName = a.Name
			case *ast.SelectorExpr:
				leafName = a.Sel.Name
			default:
				return true
			}

			if !safetyNameSuggestsAmount(leafName) {
				return true
			}

			exprKey := safetyExprString(arg)
			if checkedExprs[exprKey] {
				return true
			}

			findings = append(findings, ctx.NewFinding(
				meta,
				call,
				fmt.Sprintf("unchecked integer conversion `%s(%s)` without a bounds check (`< 0`, `>= 0`, `> 0`, or `<= 0`) in `%s`", typeIdent.Name, exprKey, fn.Name.Name),
			))
			return true
		})
	}

	return findings
}

func safetyUnwrapParen(expr ast.Expr) ast.Expr {
	for {
		p, ok := expr.(*ast.ParenExpr)
		if !ok {
			return expr
		}
		expr = p.X
	}
}

func safetyCollectZeroBoundsChecks(body *ast.BlockStmt) map[string]bool {
	checked := make(map[string]bool)
	ast.Inspect(body, func(n ast.Node) bool {
		bin, ok := n.(*ast.BinaryExpr)
		if !ok {
			return true
		}
		switch bin.Op {
		case token.LSS, token.LEQ, token.GTR, token.GEQ:
			if safetyIsZeroLit(bin.Y) {
				if key := safetyExprString(safetyUnwrapParen(bin.X)); key != "" {
					checked[key] = true
				}
			} else if safetyIsZeroLit(bin.X) {
				if key := safetyExprString(safetyUnwrapParen(bin.Y)); key != "" {
					checked[key] = true
				}
			}
		}
		return true
	})
	return checked
}

func safetyIsZeroLit(expr ast.Expr) bool {
	lit, ok := safetyUnwrapParen(expr).(*ast.BasicLit)
	return ok && lit.Kind == token.INT && lit.Value == "0"
}

func safetyNameSuggestsAmount(name string) bool {
	words := safetySplitIdentWords(name)
	for _, w := range words {
		if safetyAmountKeywords[w] {
			return true
		}
	}
	return false
}

// safetySplitIdentWords splits camelCase and snake_case identifiers into lowercase words.
func safetySplitIdentWords(name string) []string {
	var words []string
	var cur []rune
	runes := []rune(name)
	for i, r := range runes {
		if r == '_' {
			if len(cur) > 0 {
				words = append(words, strings.ToLower(string(cur)))
				cur = cur[:0]
			}
			continue
		}
		if i > 0 && unicode.IsUpper(r) && len(cur) > 0 {
			prev := runes[i-1]
			nextIsLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || nextIsLower {
				words = append(words, strings.ToLower(string(cur)))
				cur = cur[:0]
			}
		}
		cur = append(cur, r)
	}
	if len(cur) > 0 {
		words = append(words, strings.ToLower(string(cur)))
	}
	return words
}

// safetyExprString renders a simple ident/selector expression as a canonical string.
func safetyExprString(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		left := safetyExprString(e.X)
		if left == "" {
			return e.Sel.Name
		}
		return left + "." + e.Sel.Name
	default:
		return ""
	}
}
