package rules

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"

	"github.com/elangrr/aegis/internal/analyzer"
)

// ValueDoSRules returns the AEG005..AEG008 value transfer, reentrancy, DoS, and reliability rules.
func ValueDoSRules() []analyzer.Rule {
	return []analyzer.Rule{
		gno005Rule{},
		gno006Rule{},
		gno007Rule{},
		gno008Rule{},
	}
}

// -----------------------------------------------------------------------------
// AEG005: Unchecked OriginSend() coin denom/amount or unchecked SendCoins amount
// -----------------------------------------------------------------------------

type gno005Rule struct{}

func (gno005Rule) Meta() analyzer.RuleMetadata {
	return analyzer.RuleMetadata{
		ID:       "AEG005",
		Title:    "Unchecked Coin Transfer or OriginSend Validation",
		Category: "value-transfer",
		Severity: analyzer.SeverityHigh,
		Description: "Detects OriginSend() coins indexed or read via AmountOf() without validating " +
			"length, denomination, and positive amount, as well as SendCoins() calls using an unvalidated amount parameter.",
		Suggestion: "Validate len(sent), expected coin denomination (e.g. \"ugnot\"), and that the amount is strictly positive (amount > 0) or meets the required minimum before mutating state or transferring coins.",
	}
}

func (r gno005Rule) Check(ctx *analyzer.FileContext) []analyzer.Finding {
	meta := r.Meta()
	var findings []analyzer.Finding

	for _, decl := range ctx.AST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		findings = append(findings, vdCheckOriginSend(ctx, meta, fn)...)
		findings = append(findings, vdCheckSendCoins(ctx, meta, fn)...)
	}

	return findings
}

func vdCheckOriginSend(ctx *analyzer.FileContext, meta analyzer.RuleMetadata, fn *ast.FuncDecl) []analyzer.Finding {
	var findings []analyzer.Finding

	// Track variables assigned from OriginSend(), indexed coins, and amounts.
	originVars := map[string]bool{}
	coinVars := map[string]string{}       // coinVar -> originVar
	coinAmtVars := map[string]string{}    // amtVar -> originVar (from coin.Amount or sent[i].Amount)
	amountOfVars := map[string]ast.Node{} // amtVar -> AmountOf call expr

	// Track direct chained calls like std.OriginSend()[0] or std.OriginSend().AmountOf("ugnot").
	var directIndexes []*ast.IndexExpr
	var directAmountOfs []*ast.CallExpr
	var varAmountOfs []*ast.CallExpr

	// Collect all binary comparisons in the function for validation checks.
	var comparisons []*ast.BinaryExpr

	// First pass: identify OriginSend assignments, derived vars, and comparisons.
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.BinaryExpr:
			if vdIsComparisonOp(node.Op) {
				comparisons = append(comparisons, node)
			}
		case *ast.AssignStmt:
			for i, rhs := range node.Rhs {
				if i >= len(node.Lhs) {
					break
				}
				lhsIdent, ok := node.Lhs[i].(*ast.Ident)
				if !ok || lhsIdent.Name == "_" {
					continue
				}
				if vdIsOriginSendCall(rhs) {
					originVars[lhsIdent.Name] = true
				}
			}
		case *ast.ValueSpec:
			for i, rhs := range node.Values {
				if i >= len(node.Names) {
					break
				}
				name := node.Names[i].Name
				if name == "_" {
					continue
				}
				if vdIsOriginSendCall(rhs) {
					originVars[name] = true
				}
			}
		}
		return true
	})

	// Second pass: identify derived coin/amount variables and direct chained calls.
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			for i, rhs := range node.Rhs {
				if i >= len(node.Lhs) {
					break
				}
				lhsIdent, ok := node.Lhs[i].(*ast.Ident)
				if !ok || lhsIdent.Name == "_" {
					continue
				}
				if idx, ok := rhs.(*ast.IndexExpr); ok {
					if xIdent, ok := idx.X.(*ast.Ident); ok && originVars[xIdent.Name] {
						coinVars[lhsIdent.Name] = xIdent.Name
					}
				}
				if sel, ok := rhs.(*ast.SelectorExpr); ok && sel.Sel.Name == "Amount" {
					if orig := vdOriginVarFromCoinExpr(sel.X, originVars, coinVars); orig != "" {
						coinAmtVars[lhsIdent.Name] = orig
					}
				}
				if call, ok := rhs.(*ast.CallExpr); ok && vdIsAmountOfCall(call) {
					if vdExprReferencesOrigin(call.Fun.(*ast.SelectorExpr).X, originVars) {
						amountOfVars[lhsIdent.Name] = call
					}
				}
			}
		case *ast.ValueSpec:
			for i, rhs := range node.Values {
				if i >= len(node.Names) {
					break
				}
				name := node.Names[i].Name
				if name == "_" {
					continue
				}
				if idx, ok := rhs.(*ast.IndexExpr); ok {
					if xIdent, ok := idx.X.(*ast.Ident); ok && originVars[xIdent.Name] {
						coinVars[name] = xIdent.Name
					}
				}
				if sel, ok := rhs.(*ast.SelectorExpr); ok && sel.Sel.Name == "Amount" {
					if orig := vdOriginVarFromCoinExpr(sel.X, originVars, coinVars); orig != "" {
						coinAmtVars[name] = orig
					}
				}
				if call, ok := rhs.(*ast.CallExpr); ok && vdIsAmountOfCall(call) {
					if vdExprReferencesOrigin(call.Fun.(*ast.SelectorExpr).X, originVars) {
						amountOfVars[name] = call
					}
				}
			}
		case *ast.IndexExpr:
			if vdIsOriginSendCall(node.X) {
				directIndexes = append(directIndexes, node)
			}
		case *ast.CallExpr:
			if vdIsAmountOfCall(node) {
				recv := node.Fun.(*ast.SelectorExpr).X
				if vdIsOriginSendCall(recv) {
					directAmountOfs = append(directAmountOfs, node)
				} else if ident, ok := recv.(*ast.Ident); ok && originVars[ident.Name] {
					varAmountOfs = append(varAmountOfs, node)
				}
			}
		}
		return true
	})

	// Flag direct OriginSend()[i] indexing.
	for _, idx := range directIndexes {
		findings = append(findings, ctx.NewFinding(
			meta,
			idx,
			"OriginSend() result is indexed directly without checking length, denomination, or amount",
		))
	}

	// Check each originVar that is indexed (e.g., sent[0]).
	firstIndexByVar := map[string]*ast.IndexExpr{}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		idx, ok := n.(*ast.IndexExpr)
		if !ok {
			return true
		}
		if ident, ok := idx.X.(*ast.Ident); ok && originVars[ident.Name] {
			if _, exists := firstIndexByVar[ident.Name]; !exists {
				firstIndexByVar[ident.Name] = idx
			}
		}
		return true
	})

	for origVar, firstIdx := range firstIndexByVar {
		hasLenCheck := false
		hasDenomCheck := false
		hasAmountCheck := false

		for _, cmp := range comparisons {
			if vdComparesLenOf(cmp, origVar) {
				hasLenCheck = true
			}
			if vdComparesDenomOf(cmp, origVar, coinVars) {
				hasDenomCheck = true
			}
			if vdComparesAmountOf(cmp, origVar, coinVars, coinAmtVars) {
				hasAmountCheck = true
			}
		}

		var missing []string
		if !hasLenCheck {
			missing = append(missing, fmt.Sprintf("len(%s)", origVar))
		}
		if !hasDenomCheck {
			missing = append(missing, "coin denomination (.Denom)")
		}
		if !hasAmountCheck {
			missing = append(missing, "positive/minimum amount (.Amount)")
		}
		if len(missing) > 0 {
			findings = append(findings, ctx.NewFinding(
				meta,
				firstIdx,
				fmt.Sprintf("OriginSend() slice %q is indexed without validating %s", origVar, strings.Join(missing, ", ")),
			))
		}
	}

	// Check AmountOf() calls (both direct and via originVar).
	checkedCalls := map[ast.Node]bool{}
	for amtVar, callNode := range amountOfVars {
		checkedCalls[callNode] = true
		if !vdVarIsCompared(amtVar, comparisons) {
			findings = append(findings, ctx.NewFinding(
				meta,
				callNode,
				fmt.Sprintf("OriginSend().AmountOf(...) result %q is not validated for positive or minimum amount", amtVar),
			))
		}
	}

	for _, call := range append(directAmountOfs, varAmountOfs...) {
		if checkedCalls[call] {
			continue
		}
		if !vdNodeInComparisons(call, comparisons) {
			findings = append(findings, ctx.NewFinding(
				meta,
				call,
				"OriginSend().AmountOf(...) result is used without validating that the amount is positive or meets a minimum",
			))
		}
	}

	return findings
}

func vdCheckSendCoins(ctx *analyzer.FileContext, meta analyzer.RuleMetadata, fn *ast.FuncDecl) []analyzer.Finding {
	numericParams := vdNumericParamNames(fn)
	if len(numericParams) == 0 {
		return nil
	}

	// Track comparisons on numeric params and taint propagation to local variables.
	var comparisons []*ast.BinaryExpr
	taint := map[string]map[string]bool{} // localVar -> set of numeric param names

	for p := range numericParams {
		taint[p] = map[string]bool{p: true}
	}

	// Propagate taint in two passes to handle sequential local assignments.
	for pass := 0; pass < 2; pass++ {
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.BinaryExpr:
				if pass == 0 && vdIsComparisonOp(node.Op) {
					comparisons = append(comparisons, node)
				}
			case *ast.AssignStmt:
				for i, rhs := range node.Rhs {
					if i >= len(node.Lhs) {
						break
					}
					lhsIdent, ok := node.Lhs[i].(*ast.Ident)
					if !ok || lhsIdent.Name == "_" {
						continue
					}
					params := vdExprTaintedParams(rhs, taint)
					if len(params) > 0 {
						if taint[lhsIdent.Name] == nil {
							taint[lhsIdent.Name] = map[string]bool{}
						}
						for p := range params {
							taint[lhsIdent.Name][p] = true
						}
					}
				}
			case *ast.ValueSpec:
				for i, rhs := range node.Values {
					if i >= len(node.Names) {
						break
					}
					name := node.Names[i].Name
					if name == "_" {
						continue
					}
					params := vdExprTaintedParams(rhs, taint)
					if len(params) > 0 {
						if taint[name] == nil {
							taint[name] = map[string]bool{}
						}
						for p := range params {
							taint[name][p] = true
						}
					}
				}
			}
			return true
		})
	}

	var findings []analyzer.Finding
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || !vdIsSendCoinsCall(call) {
			return true
		}
		if len(call.Args) == 0 {
			return true
		}
		// SendCoins(from, to, coins): coins is the 3rd argument (index 2), or last arg if fewer.
		coinsArgIdx := len(call.Args) - 1
		if len(call.Args) >= 3 {
			coinsArgIdx = 2
		}
		usedParams := vdExprTaintedParams(call.Args[coinsArgIdx], taint)
		for p := range usedParams {
			if !vdVarIsCompared(p, comparisons) {
				findings = append(findings, ctx.NewFinding(
					meta,
					call,
					fmt.Sprintf("SendCoins() uses amount derived from parameter %q without checking > 0 or <= 0", p),
				))
				break
			}
		}
		return true
	})

	return findings
}

func vdIsOriginSendCall(expr ast.Expr) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "OriginSend"
}

func vdIsAmountOfCall(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "AmountOf"
}

func vdIsSendCoinsCall(call *ast.CallExpr) bool {
	switch fn := call.Fun.(type) {
	case *ast.SelectorExpr:
		return fn.Sel.Name == "SendCoins"
	case *ast.Ident:
		return fn.Name == "SendCoins"
	default:
		return false
	}
}

func vdExprReferencesOrigin(expr ast.Expr, originVars map[string]bool) bool {
	if vdIsOriginSendCall(expr) {
		return true
	}
	if ident, ok := expr.(*ast.Ident); ok && originVars[ident.Name] {
		return true
	}
	return false
}

func vdOriginVarFromCoinExpr(expr ast.Expr, originVars map[string]bool, coinVars map[string]string) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return coinVars[e.Name]
	case *ast.IndexExpr:
		if ident, ok := e.X.(*ast.Ident); ok && originVars[ident.Name] {
			return ident.Name
		}
	}
	return ""
}

func vdIsComparisonOp(op token.Token) bool {
	switch op {
	case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
		return true
	default:
		return false
	}
}

func vdComparesLenOf(cmp *ast.BinaryExpr, varName string) bool {
	return vdIsLenCallOn(cmp.X, varName) || vdIsLenCallOn(cmp.Y, varName)
}

func vdIsLenCallOn(expr ast.Expr, varName string) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return false
	}
	fnIdent, ok := call.Fun.(*ast.Ident)
	if !ok || fnIdent.Name != "len" {
		return false
	}
	argIdent, ok := call.Args[0].(*ast.Ident)
	return ok && argIdent.Name == varName
}

func vdComparesDenomOf(cmp *ast.BinaryExpr, origVar string, coinVars map[string]string) bool {
	if cmp.Op != token.EQL && cmp.Op != token.NEQ {
		return false
	}
	return vdIsCoinField(cmp.X, "Denom", origVar, coinVars) || vdIsCoinField(cmp.Y, "Denom", origVar, coinVars)
}

func vdComparesAmountOf(cmp *ast.BinaryExpr, origVar string, coinVars map[string]string, coinAmtVars map[string]string) bool {
	checkSide := func(e ast.Expr) bool {
		if vdIsCoinField(e, "Amount", origVar, coinVars) {
			return true
		}
		if ident, ok := e.(*ast.Ident); ok && coinAmtVars[ident.Name] == origVar {
			return true
		}
		return false
	}
	return checkSide(cmp.X) || checkSide(cmp.Y)
}

func vdIsCoinField(expr ast.Expr, field, origVar string, coinVars map[string]string) bool {
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != field {
		return false
	}
	switch recv := sel.X.(type) {
	case *ast.Ident:
		return coinVars[recv.Name] == origVar
	case *ast.IndexExpr:
		if ident, ok := recv.X.(*ast.Ident); ok && ident.Name == origVar {
			return true
		}
	}
	return false
}

func vdVarIsCompared(varName string, comparisons []*ast.BinaryExpr) bool {
	for _, cmp := range comparisons {
		found := false
		ast.Inspect(cmp, func(n ast.Node) bool {
			if found {
				return false
			}
			if ident, ok := n.(*ast.Ident); ok && ident.Name == varName {
				found = true
				return false
			}
			return true
		})
		if found {
			return true
		}
	}
	return false
}

func vdNodeInComparisons(target ast.Node, comparisons []*ast.BinaryExpr) bool {
	for _, cmp := range comparisons {
		found := false
		ast.Inspect(cmp, func(n ast.Node) bool {
			if found {
				return false
			}
			if n == target {
				found = true
				return false
			}
			return true
		})
		if found {
			return true
		}
	}
	return false
}

func vdNumericParamNames(fn *ast.FuncDecl) map[string]bool {
	out := map[string]bool{}
	if fn.Type == nil || fn.Type.Params == nil {
		return out
	}
	for _, field := range fn.Type.Params.List {
		if !vdIsNumericType(field.Type) {
			continue
		}
		for _, name := range field.Names {
			if name.Name != "_" {
				out[name.Name] = true
			}
		}
	}
	return out
}

func vdIsNumericType(expr ast.Expr) bool {
	switch t := expr.(type) {
	case *ast.Ident:
		switch t.Name {
		case "int", "int8", "int16", "int32", "int64",
			"uint", "uint8", "uint16", "uint32", "uint64",
			"float32", "float64":
			return true
		}
	case *ast.StarExpr:
		return vdIsNumericType(t.X)
	case *ast.SelectorExpr:
		// e.g. bigint.Int, u256.Uint
		if t.Sel.Name == "Int" || t.Sel.Name == "Uint" {
			return true
		}
	}
	return false
}

func vdExprTaintedParams(expr ast.Expr, taint map[string]map[string]bool) map[string]bool {
	res := map[string]bool{}
	ast.Inspect(expr, func(n ast.Node) bool {
		ident, ok := n.(*ast.Ident)
		if !ok {
			return true
		}
		if ps, ok := taint[ident.Name]; ok {
			for p := range ps {
				res[p] = true
			}
		}
		return true
	})
	return res
}

// -----------------------------------------------------------------------------
// AEG006: State mutation after external realm call or coin transfer (CEI)
// -----------------------------------------------------------------------------

type gno006Rule struct{}

func (gno006Rule) Meta() analyzer.RuleMetadata {
	return analyzer.RuleMetadata{
		ID:       "AEG006",
		Title:    "State Mutation After External Call (Reentrancy / CEI Violation)",
		Category: "reentrancy",
		Severity: analyzer.SeverityCritical,
		Description: "Detects package-level state mutations occurring after an external realm call (gno.land/r/...) " +
			"or banker SendCoins() transfer within the same function, violating the Checks-Effects-Interactions pattern.",
		Suggestion: "Apply the Checks-Effects-Interactions (CEI) pattern: update all package-level state variables and AVL trees BEFORE calling external realms or sending coins.",
	}
}

func (r gno006Rule) Check(ctx *analyzer.FileContext) []analyzer.Finding {
	if !ctx.IsRealm || ctx.AST == nil {
		return nil
	}
	meta := r.Meta()
	pkgVars := vdCollectPkgVars(ctx.AST)
	var externalCallers, stateMutators map[string]bool
	if ctx.Package != nil {
		for k, v := range ctx.Package.PackageVars {
			if v {
				pkgVars[k] = true
			}
		}
		externalCallers = ctx.Package.ExternalCallers
		stateMutators = ctx.Package.StateMutators
	}
	if len(pkgVars) == 0 && len(stateMutators) == 0 {
		return nil
	}

	var findings []analyzer.Finding
	for _, decl := range ctx.AST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		shadowed := vdCollectLocalNames(fn)
		vdCheckCEIBlock(ctx, meta, fn.Body.List, pkgVars, shadowed, externalCallers, stateMutators, "", &findings)
	}
	return findings
}

// vdCheckCEIBlock walks a statement list in order and returns the description of an
// external call if one occurs on a path that falls through the end of the block.
func vdCheckCEIBlock(
	ctx *analyzer.FileContext,
	meta analyzer.RuleMetadata,
	stmts []ast.Stmt,
	pkgVars map[string]bool,
	shadowed map[string]bool,
	externalCallers map[string]bool,
	stateMutators map[string]bool,
	incomingExtCall string,
	findings *[]analyzer.Finding,
) string {
	extCall := incomingExtCall
	flagMutations := func(node ast.Node, callDesc string) {
		if node == nil || callDesc == "" {
			return
		}
		for _, mut := range vdFindStateMutations(node, pkgVars, shadowed, stateMutators) {
			*findings = append(*findings, ctx.NewFinding(
				meta,
				mut.node,
				fmt.Sprintf("state mutation (%s) occurs after external call %s; apply Checks-Effects-Interactions by updating state before external calls or coin transfers", mut.desc, callDesc),
			))
		}
	}

	for _, stmt := range stmts {
		// Defer executes at function exit, not inline.
		if _, isDefer := stmt.(*ast.DeferStmt); isDefer {
			continue
		}

		// Recurse into nested control-flow blocks and track whether an external call
		// happens on a path that falls through to subsequent statements.
		switch s := stmt.(type) {
		case *ast.IfStmt:
			if extCall != "" && s.Init != nil {
				flagMutations(s.Init, extCall)
			}
			if extCall == "" {
				if s.Init != nil {
					if c := vdFindExternalCallInStmt(ctx, s.Init, externalCallers, shadowed); c != "" {
						extCall = c
					}
				}
				if extCall == "" {
					if c := vdFindExternalCallInExpr(ctx, s.Cond, externalCallers, shadowed); c != "" {
						extCall = c
					}
				}
			}
			thenExt := vdCheckCEIBlock(ctx, meta, s.Body.List, pkgVars, shadowed, externalCallers, stateMutators, extCall, findings)
			var elseExt string
			if s.Else != nil {
				switch e := s.Else.(type) {
				case *ast.BlockStmt:
					elseExt = vdCheckCEIBlock(ctx, meta, e.List, pkgVars, shadowed, externalCallers, stateMutators, extCall, findings)
				case *ast.IfStmt:
					elseExt = vdCheckCEIBlock(ctx, meta, []ast.Stmt{e}, pkgVars, shadowed, externalCallers, stateMutators, extCall, findings)
				}
			}
			if extCall == "" {
				if thenExt != "" && !vdBlockTerminates(s.Body.List) {
					extCall = thenExt
				} else if elseExt != "" {
					if eb, ok := s.Else.(*ast.BlockStmt); !ok || !vdBlockTerminates(eb.List) {
						extCall = elseExt
					}
				}
			}
		case *ast.ForStmt:
			if extCall != "" {
				flagMutations(s.Init, extCall)
				flagMutations(s.Post, extCall)
			}
			loopExt := vdCheckCEIBlock(ctx, meta, s.Body.List, pkgVars, shadowed, externalCallers, stateMutators, extCall, findings)
			if extCall == "" && loopExt != "" {
				extCall = loopExt
			}
		case *ast.RangeStmt:
			loopExt := vdCheckCEIBlock(ctx, meta, s.Body.List, pkgVars, shadowed, externalCallers, stateMutators, extCall, findings)
			if extCall == "" && loopExt != "" {
				extCall = loopExt
			}
		case *ast.BlockStmt:
			innerExt := vdCheckCEIBlock(ctx, meta, s.List, pkgVars, shadowed, externalCallers, stateMutators, extCall, findings)
			if extCall == "" && innerExt != "" && !vdBlockTerminates(s.List) {
				extCall = innerExt
			}
		case *ast.SwitchStmt:
			if extCall != "" && s.Init != nil {
				flagMutations(s.Init, extCall)
			}
			for _, cc := range s.Body.List {
				if clause, ok := cc.(*ast.CaseClause); ok {
					clauseExt := vdCheckCEIBlock(ctx, meta, clause.Body, pkgVars, shadowed, externalCallers, stateMutators, extCall, findings)
					if extCall == "" && clauseExt != "" && !vdBlockTerminates(clause.Body) {
						extCall = clauseExt
					}
				}
			}
		default:
			if extCall != "" {
				flagMutations(stmt, extCall)
			} else {
				if c := vdFindExternalCallInStmt(ctx, stmt, externalCallers, shadowed); c != "" {
					extCall = c
				}
			}
		}
	}
	return extCall
}

func vdFindExternalCallInStmt(ctx *analyzer.FileContext, stmt ast.Stmt, externalCallers, shadowed map[string]bool) string {
	var found string
	ast.Inspect(stmt, func(n ast.Node) bool {
		if found != "" {
			return false
		}
		if _, isLit := n.(*ast.FuncLit); isLit {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if desc := vdExternalCallDesc(ctx, call, externalCallers, shadowed); desc != "" {
			found = desc
			return false
		}
		return true
	})
	return found
}

func vdFindExternalCallInExpr(ctx *analyzer.FileContext, expr ast.Expr, externalCallers, shadowed map[string]bool) string {
	if expr == nil {
		return ""
	}
	var found string
	ast.Inspect(expr, func(n ast.Node) bool {
		if found != "" {
			return false
		}
		if _, isLit := n.(*ast.FuncLit); isLit {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if desc := vdExternalCallDesc(ctx, call, externalCallers, shadowed); desc != "" {
			found = desc
			return false
		}
		return true
	})
	return found
}

func vdExternalCallDesc(ctx *analyzer.FileContext, call *ast.CallExpr, externalCallers, shadowed map[string]bool) string {
	if vdIsSendCoinsCall(call) {
		return "SendCoins()"
	}
	if ident, ok := call.Fun.(*ast.Ident); ok {
		if externalCallers != nil && externalCallers[ident.Name] && !shadowed[ident.Name] {
			return fmt.Sprintf("%s() (external call)", ident.Name)
		}
		return ""
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	pkgIdent, ok := sel.X.(*ast.Ident)
	if !ok {
		return ""
	}
	impPath, ok := ctx.Imports[pkgIdent.Name]
	if !ok {
		return ""
	}
	if strings.HasPrefix(impPath, "gno.land/r/") {
		return fmt.Sprintf("%s.%s() (%s)", pkgIdent.Name, sel.Sel.Name, impPath)
	}
	return ""
}

func vdBlockTerminates(stmts []ast.Stmt) bool {
	if len(stmts) == 0 {
		return false
	}
	last := stmts[len(stmts)-1]
	switch s := last.(type) {
	case *ast.ReturnStmt:
		return true
	case *ast.ExprStmt:
		if call, ok := s.X.(*ast.CallExpr); ok {
			if ident, ok := call.Fun.(*ast.Ident); ok && ident.Name == "panic" {
				return true
			}
		}
	}
	return false
}

// -----------------------------------------------------------------------------
// AEG007: Unbounded avl.Tree / avl.Pager iteration
// -----------------------------------------------------------------------------

type gno007Rule struct{}

func (gno007Rule) Meta() analyzer.RuleMetadata {
	return analyzer.RuleMetadata{
		ID:       "AEG007",
		Title:    "Unbounded AVL Tree Iteration (Gas Limit / DoS)",
		Category: "dos",
		Severity: analyzer.SeverityMedium,
		Description: "Detects calls to Iterate(), ReverseIterate(), or IterateByOffset() whose callback " +
			"never returns true, causing a full traversal of growing state that can exceed gas limits.",
		Suggestion: "Enforce an upper bound / pagination limit inside the iteration callback and return true once the limit is reached.",
	}
}

func (r gno007Rule) Check(ctx *analyzer.FileContext) []analyzer.Finding {
	meta := r.Meta()
	var findings []analyzer.Finding

	// Index same-file top-level functions in case a named callback is passed.
	fileFuncs := map[string]*ast.FuncDecl{}
	for _, decl := range ctx.AST.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Body != nil {
			fileFuncs[fn.Name.Name] = fn
		}
	}

	ast.Inspect(ctx.AST, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		method := sel.Sel.Name
		if method != "Iterate" && method != "ReverseIterate" && method != "IterateByOffset" {
			return true
		}
		if len(call.Args) == 0 {
			return true
		}

		// Find the callback body (FuncLit or same-file FuncDecl).
		var cbBody *ast.BlockStmt
		for _, arg := range call.Args {
			if lit, ok := arg.(*ast.FuncLit); ok && lit.Body != nil {
				cbBody = lit.Body
				break
			}
		}
		if cbBody == nil {
			lastArg := call.Args[len(call.Args)-1]
			if ident, ok := lastArg.(*ast.Ident); ok {
				if fn, exists := fileFuncs[ident.Name]; exists {
					cbBody = fn.Body
				}
			}
		}
		if cbBody == nil {
			return true
		}

		if !vdCallbackCanReturnTrue(cbBody) {
			findings = append(findings, ctx.NewFinding(
				meta,
				call,
				fmt.Sprintf("unbounded %s() call: callback never returns true to stop iteration, risking out-of-gas DoS as state grows", method),
			))
		}
		return true
	})

	return findings
}

// vdCallbackCanReturnTrue returns true if any return statement directly inside body
// (not inside a nested FuncLit) returns something other than literal `false`.
func vdCallbackCanReturnTrue(body *ast.BlockStmt) bool {
	canStop := false
	ast.Inspect(body, func(n ast.Node) bool {
		if canStop {
			return false
		}
		if _, isNestedFunc := n.(*ast.FuncLit); isNestedFunc {
			return false
		}
		ret, ok := n.(*ast.ReturnStmt)
		if !ok {
			return true
		}
		if len(ret.Results) == 0 {
			// Naked return: could return a named bool variable that was set to true.
			canStop = true
			return false
		}
		for _, res := range ret.Results {
			if ident, ok := res.(*ast.Ident); ok && ident.Name == "false" {
				continue
			}
			// Returning `true`, a boolean expression (e.g. `count >= limit`), or a variable.
			canStop = true
			return false
		}
		return true
	})
	return canStop
}

// -----------------------------------------------------------------------------
// AEG008: State mutation or unguarded panic inside Render(path string) string
// -----------------------------------------------------------------------------

type gno008Rule struct{}

func (gno008Rule) Meta() analyzer.RuleMetadata {
	return analyzer.RuleMetadata{
		ID:       "AEG008",
		Title:    "State Mutation or Unguarded Panic in Render()",
		Category: "reliability",
		Severity: analyzer.SeverityMedium,
		Description: "Detects explicit panic() calls and package-level state mutations (variable assignments, " +
			"AVL tree Set/Remove/Delete, or SendCoins) inside Render().",
		Suggestion: "Keep Render() strictly read-only and return a formatted error or markdown message instead of panicking.",
	}
}

func (r gno008Rule) Check(ctx *analyzer.FileContext) []analyzer.Finding {
	meta := r.Meta()
	pkgVars := vdCollectPkgVars(ctx.AST)
	var findings []analyzer.Finding

	for _, decl := range ctx.AST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || fn.Name.Name != "Render" || fn.Body == nil {
			continue
		}

		shadowed := vdCollectShadowedVars(fn, pkgVars)

		// 1. Flag explicit panic(...) calls inside Render.
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if ident, ok := call.Fun.(*ast.Ident); ok && ident.Name == "panic" {
				findings = append(findings, ctx.NewFinding(
					meta,
					call,
					"explicit panic() inside Render() breaks the realm's web view for all users; return an error string/markdown instead",
				))
				return false
			}
			if vdIsSendCoinsCall(call) {
				findings = append(findings, ctx.NewFinding(
					meta,
					call,
					"SendCoins() state mutation inside read-only Render() function",
				))
				return false
			}
			return true
		})

		// 2. Flag package-level state mutations inside Render.
		if len(pkgVars) > 0 {
			for _, mut := range vdFindStateMutations(fn.Body, pkgVars, shadowed, nil) {
				findings = append(findings, ctx.NewFinding(
					meta,
					mut.node,
					fmt.Sprintf("package-level state mutation (%s) inside read-only Render() function", mut.desc),
				))
			}
		}
	}

	return findings
}

// -----------------------------------------------------------------------------
// Shared package-level state mutation helpers (prefixed with vd to avoid collisions)
// -----------------------------------------------------------------------------

type vdStateMutation struct {
	node ast.Node
	desc string
}

func vdCollectPkgVars(file *ast.File) map[string]bool {
	vars := map[string]bool{}
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.VAR {
			continue
		}
		for _, spec := range gen.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for _, name := range vs.Names {
				if name.Name != "_" {
					vars[name.Name] = true
				}
			}
		}
	}
	return vars
}

func vdCollectLocalNames(fn *ast.FuncDecl) map[string]bool {
	locals := map[string]bool{}
	if fn.Type != nil && fn.Type.Params != nil {
		for _, f := range fn.Type.Params.List {
			for _, name := range f.Names {
				if name.Name != "_" {
					locals[name.Name] = true
				}
			}
		}
	}
	if fn.Type != nil && fn.Type.Results != nil {
		for _, f := range fn.Type.Results.List {
			for _, name := range f.Names {
				if name.Name != "_" {
					locals[name.Name] = true
				}
			}
		}
	}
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
		case *ast.ValueSpec:
			for _, name := range node.Names {
				if name.Name != "_" {
					locals[name.Name] = true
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

func vdCollectShadowedVars(fn *ast.FuncDecl, pkgVars map[string]bool) map[string]bool {
	shadowed := map[string]bool{}
	for name := range vdCollectLocalNames(fn) {
		if pkgVars[name] {
			shadowed[name] = true
		}
	}
	return shadowed
}

func vdFindStateMutations(root ast.Node, pkgVars map[string]bool, shadowed map[string]bool, stateMutators map[string]bool) []vdStateMutation {
	var muts []vdStateMutation
	ast.Inspect(root, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			if node.Tok == token.DEFINE {
				return true
			}
			for _, lhs := range node.Lhs {
				if v := vdRootPkgVar(lhs, pkgVars, shadowed); v != "" {
					muts = append(muts, vdStateMutation{
						node: node,
						desc: fmt.Sprintf("assignment to %s", v),
					})
					break
				}
			}
		case *ast.IncDecStmt:
			if v := vdRootPkgVar(node.X, pkgVars, shadowed); v != "" {
				muts = append(muts, vdStateMutation{
					node: node,
					desc: fmt.Sprintf("update to %s", v),
				})
			}
		case *ast.CallExpr:
			switch fn := node.Fun.(type) {
			case *ast.SelectorExpr:
				m := fn.Sel.Name
				if m == "Set" || m == "Remove" || m == "Delete" || m == "Append" {
					if v := vdRootPkgVar(fn.X, pkgVars, shadowed); v != "" {
						muts = append(muts, vdStateMutation{
							node: node,
							desc: fmt.Sprintf("%s.%s()", v, m),
						})
					}
				}
			case *ast.Ident:
				if fn.Name == "delete" && len(node.Args) >= 1 {
					if v := vdRootPkgVar(node.Args[0], pkgVars, shadowed); v != "" {
						muts = append(muts, vdStateMutation{
							node: node,
							desc: fmt.Sprintf("delete(%s, ...)", v),
						})
					}
				} else if stateMutators != nil && stateMutators[fn.Name] && !shadowed[fn.Name] {
					muts = append(muts, vdStateMutation{
						node: node,
						desc: fmt.Sprintf("%s() (mutates state)", fn.Name),
					})
				}
			}
		}
		return true
	})
	return muts
}

func vdRootPkgVar(expr ast.Expr, pkgVars map[string]bool, shadowed map[string]bool) string {
	cur := expr
	for cur != nil {
		switch e := cur.(type) {
		case *ast.Ident:
			if pkgVars[e.Name] && !shadowed[e.Name] {
				return e.Name
			}
			return ""
		case *ast.SelectorExpr:
			cur = e.X
		case *ast.IndexExpr:
			cur = e.X
		case *ast.StarExpr:
			cur = e.X
		case *ast.ParenExpr:
			cur = e.X
		default:
			return ""
		}
	}
	return ""
}
