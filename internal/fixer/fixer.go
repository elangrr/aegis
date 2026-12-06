package fixer

import (
	"fmt"
	"go/ast"
	"go/token"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/elangrr/aegis/internal/analyzer"
)

// DiffLine represents one line in a unified diff between original and fixed source.
type DiffLine struct {
	Kind string `json:"kind"` // "context", "removed", "added"
	Line int    `json:"line"`
	Text string `json:"text"`
}

// AppliedFix describes a single remediation applied to the source.
type AppliedFix struct {
	RuleID      string `json:"rule_id"`
	Line        int    `json:"line"`
	Description string `json:"description"`
}

// FixResult holds the before/after source, applied fixes, and unified diff.
type FixResult struct {
	Original  string       `json:"original"`
	Fixed     string       `json:"fixed"`
	Changed   bool         `json:"changed"`
	Applied   []AppliedFix `json:"applied"`
	Unfixable []string     `json:"unfixable,omitempty"`
	Diff      []DiffLine   `json:"diff"`
}

// CanAutoFix reports whether the given rule ID has a deterministic auto-fix.
func CanAutoFix(ruleID string) bool {
	switch strings.ToUpper(strings.TrimSpace(ruleID)) {
	case "AEG001", "AEG003", "AEG005", "AEG006", "AEG007", "AEG008", "AEG009":
		return true
	default:
		return false
	}
}

type lineEditKind int

const (
	lineEditInsert lineEditKind = iota
	lineEditMoveUp
)

// lineEdit describes a structural line shift so original finding line numbers
// stay mapped to their exact current 1-based line numbers across multiple fixes.
type lineEdit struct {
	kind       lineEditKind
	insertLine int // 1-based line before which count lines are inserted (can be len(lines)+1)
	count      int
	moveStart  int // 1-based inclusive start of moved block
	moveEnd    int // 1-based inclusive end of moved block
	moveTarget int // 1-based line before which the block is moved
}

func applyLineEdits(origToCurr []int, edits []lineEdit) {
	for _, ed := range edits {
		switch ed.kind {
		case lineEditInsert:
			for i := 1; i < len(origToCurr); i++ {
				if origToCurr[i] >= ed.insertLine {
					origToCurr[i] += ed.count
				}
			}
		case lineEditMoveUp:
			blockLen := ed.moveEnd - ed.moveStart + 1
			shiftUp := ed.moveStart - ed.moveTarget
			for i := 1; i < len(origToCurr); i++ {
				cur := origToCurr[i]
				if cur >= ed.moveStart && cur <= ed.moveEnd {
					origToCurr[i] = cur - shiftUp
				} else if cur >= ed.moveTarget && cur < ed.moveStart {
					origToCurr[i] = cur + blockLen
				}
			}
		}
	}
}

// Apply attempts to deterministically auto-fix the matching findings in source.
// When targetRuleID == "" and targetLine == 0, all auto-fixable findings are applied.
func Apply(filename string, source string, findings []analyzer.Finding, targetRuleID string, targetLine int) FixResult {
	res := FixResult{
		Original: source,
		Fixed:    source,
		Applied:  []AppliedFix{},
		Diff:     []DiffLine{},
	}

	if len(findings) == 0 {
		return res
	}

	parseName := filename
	if parseName == "" {
		parseName = "source.gno"
	}

	targetRule := strings.ToUpper(strings.TrimSpace(targetRuleID))
	type dedupKey struct {
		rule string
		line int
	}
	seen := make(map[dedupKey]bool)
	var fixable []analyzer.Finding

	for _, f := range findings {
		ruleID := strings.ToUpper(strings.TrimSpace(f.RuleID))
		if targetRule != "" && ruleID != targetRule {
			continue
		}
		if targetLine > 0 && f.Line != targetLine {
			continue
		}

		key := dedupKey{rule: ruleID, line: f.Line}
		if seen[key] {
			continue
		}
		seen[key] = true

		if !CanAutoFix(ruleID) {
			res.Unfixable = append(res.Unfixable, fmt.Sprintf("%s at line %d: manual remediation required", ruleID, f.Line))
			continue
		}
		f.RuleID = ruleID
		fixable = append(fixable, f)
	}

	if len(fixable) == 0 {
		return res
	}

	// Sort deterministically by original line ascending, then rule ID ascending.
	sort.Slice(fixable, func(i, j int) bool {
		if fixable[i].Line != fixable[j].Line {
			return fixable[i].Line < fixable[j].Line
		}
		return fixable[i].RuleID < fixable[j].RuleID
	})

	lines := strings.Split(source, "\n")
	origToCurr := make([]int, len(lines)+1)
	for i := 1; i <= len(lines); i++ {
		origToCurr[i] = i
	}

	current := source
	for _, f := range fixable {
		if f.Line < 1 || f.Line >= len(origToCurr) {
			res.Unfixable = append(res.Unfixable, fmt.Sprintf("%s at line %d: line out of range", f.RuleID, f.Line))
			continue
		}

		ctx, err := analyzer.ParseSource(parseName, []byte(current))
		if err != nil {
			res.Unfixable = append(res.Unfixable, fmt.Sprintf("%s at line %d: source does not parse", f.RuleID, f.Line))
			continue
		}
		analyzer.BuildPackageContext(filepath.Dir(ctx.Path), []*analyzer.FileContext{ctx})

		currLine := origToCurr[f.Line]
		nextLines, edits, desc, unfixReason := applySingleFix(ctx, lines, f.RuleID, currLine, f)
		if unfixReason != "" {
			res.Unfixable = append(res.Unfixable, fmt.Sprintf("%s at line %d: %s", f.RuleID, f.Line, unfixReason))
			continue
		}

		candidate := strings.Join(nextLines, "\n")
		if candidate == current {
			continue
		}

		// Verify the candidate source still parses cleanly.
		if _, parseErr := analyzer.ParseSource(parseName, []byte(candidate)); parseErr != nil {
			res.Unfixable = append(res.Unfixable, fmt.Sprintf("%s at line %d: skipped (auto-fix would break syntax)", f.RuleID, f.Line))
			continue
		}

		current = candidate
		lines = nextLines
		applyLineEdits(origToCurr, edits)
		res.Applied = append(res.Applied, AppliedFix{
			RuleID:      f.RuleID,
			Line:        f.Line,
			Description: desc,
		})
	}

	res.Fixed = current
	res.Changed = current != source
	if res.Changed {
		res.Diff = BuildDiff(source, current)
	}
	return res
}

func applySingleFix(
	ctx *analyzer.FileContext,
	lines []string,
	ruleID string,
	currLine int,
	finding analyzer.Finding,
) ([]string, []lineEdit, string, string) {
	switch ruleID {
	case "AEG001":
		return fixAEG001(ctx, lines, currLine)
	case "AEG003":
		return fixAEG003(ctx, lines, currLine)
	case "AEG005":
		return fixAEG005(ctx, lines, currLine, finding)
	case "AEG006":
		return fixAEG006(ctx, lines, currLine)
	case "AEG007":
		return fixAEG007(ctx, lines, currLine)
	case "AEG008":
		return fixAEG008(ctx, lines, currLine)
	case "AEG009":
		return fixAEG009(ctx, lines, currLine)
	default:
		return nil, nil, "", "manual remediation required"
	}
}

// -----------------------------------------------------------------------------
// AEG001: Missing caller/origin check in state-mutating exported realm function
// -----------------------------------------------------------------------------

func fixAEG001(ctx *analyzer.FileContext, lines []string, currLine int) ([]string, []lineEdit, string, string) {
	fn := findFuncDeclAtLine(ctx, currLine)
	if fn == nil || fn.Body == nil {
		return nil, nil, "", "could not locate target function"
	}

	lbraceLine, _ := ctx.PositionOf(fn.Body.Lbrace)
	rbraceLine, _ := ctx.PositionOf(fn.Body.Rbrace)
	if lbraceLine < 1 || lbraceLine > len(lines) {
		return nil, nil, "", "invalid function body location"
	}

	realmParam := funcRealmParamName(fn)
	var checkStmt string
	if realmParam != "" {
		checkStmt = fmt.Sprintf("_ = %s.Previous().Address()", realmParam)
	} else {
		checkStmt = "runtime.AssertOriginCall()"
	}

	// Single-line function body: `func Foo() { x++ }`
	if lbraceLine == rbraceLine {
		lbraceCol := ctx.Fset.Position(fn.Body.Lbrace).Column
		raw := lines[lbraceLine-1]
		if lbraceCol < 1 || lbraceCol > len(raw) {
			return nil, nil, "", "could not locate function opening brace"
		}
		updated := raw[:lbraceCol] + " " + checkStmt + ";" + raw[lbraceCol:]
		out := cloneLines(lines)
		out[lbraceLine-1] = updated
		return out, nil, fmt.Sprintf("inserted caller check `%s` in %s()", checkStmt, fn.Name.Name), ""
	}

	// If the very first statement is crossing(), insert immediately after it so AEG002 stays satisfied.
	insertAfterLine := lbraceLine
	if len(fn.Body.List) > 0 && isCrossingStmt(fn.Body.List[0]) {
		firstEndLine, _ := ctx.PositionOf(fn.Body.List[0].End())
		if firstEndLine >= lbraceLine && firstEndLine < rbraceLine {
			insertAfterLine = firstEndLine
		}
	}

	indent := bodyIndent(ctx, lines, fn.Body, currLine)
	out := insertLineAt(lines, insertAfterLine, indent+checkStmt)
	edits := []lineEdit{{kind: lineEditInsert, insertLine: insertAfterLine + 1, count: 1}}
	return out, edits, fmt.Sprintf("inserted caller check `%s` in %s()", checkStmt, fn.Name.Name), ""
}

// -----------------------------------------------------------------------------
// AEG003: OriginCaller() used for authorization
// -----------------------------------------------------------------------------

func fixAEG003(ctx *analyzer.FileContext, lines []string, currLine int) ([]string, []lineEdit, string, string) {
	fn := findEnclosingFunc(ctx, currLine)
	if fn == nil || fn.Body == nil {
		return nil, nil, "", "could not locate enclosing function"
	}

	realmParam := funcRealmParamName(fn)

	// Find OriginCaller() calls directly on currLine.
	calls := findOriginCallerCallsOnLine(ctx, fn.Body, currLine)
	targetLine := currLine

	// If not directly on currLine, look for an earlier assignment of OriginCaller()
	// to a variable referenced on currLine within the same function.
	if len(calls) == 0 {
		referenced := identsOnLine(ctx, fn.Body, currLine)
		assignLine, assignCalls := findTaintedOriginCallerAssignment(ctx, fn.Body, currLine, referenced)
		if len(assignCalls) > 0 {
			calls = assignCalls
			targetLine = assignLine
		}
	}

	if len(calls) == 0 {
		return nil, nil, "", "no OriginCaller() call found to replace"
	}

	// Replace spans on targetLine from right to left so column offsets stay valid.
	sort.Slice(calls, func(i, j int) bool {
		return calls[i].Pos() > calls[j].Pos()
	})

	lineText := lines[targetLine-1]
	lineStartOff := ctx.Fset.Position(calls[len(calls)-1].Pos()).Offset - (ctx.Fset.Position(calls[len(calls)-1].Pos()).Column - 1)
	var replacementDesc string

	for _, call := range calls {
		startPos := ctx.Fset.Position(call.Pos())
		endPos := ctx.Fset.Position(call.End())
		if startPos.Line != targetLine || endPos.Line != targetLine {
			continue
		}
		startCol := startPos.Offset - lineStartOff
		endCol := endPos.Offset - lineStartOff
		if startCol < 0 || endCol > len(lineText) || startCol >= endCol {
			continue
		}

		repl := originCallerReplacement(ctx, call, realmParam)
		lineText = lineText[:startCol] + repl + lineText[endCol:]
		replacementDesc = repl
	}

	if lineText == lines[targetLine-1] {
		return nil, nil, "", "could not rewrite OriginCaller() expression"
	}

	out := cloneLines(lines)
	out[targetLine-1] = lineText
	return out, nil, fmt.Sprintf("replaced OriginCaller() with `%s`", replacementDesc), ""
}

func originCallerReplacement(ctx *analyzer.FileContext, call *ast.CallExpr, realmParam string) string {
	if realmParam != "" {
		return fmt.Sprintf("%s.Previous().Address()", realmParam)
	}
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
		if pkgIdent, ok := sel.X.(*ast.Ident); ok {
			impPath := ctx.Imports[pkgIdent.Name]
			if pkgIdent.Name == "std" || impPath == "std" {
				return fmt.Sprintf("%s.PreviousRealm().Addr()", pkgIdent.Name)
			}
			return fmt.Sprintf("%s.PreviousRealm().Address()", pkgIdent.Name)
		}
	}
	return "runtime.PreviousRealm().Address()"
}

// -----------------------------------------------------------------------------
// AEG005: Unchecked OriginSend() coin denom/amount
// -----------------------------------------------------------------------------

func fixAEG005(ctx *analyzer.FileContext, lines []string, currLine int, finding analyzer.Finding) ([]string, []lineEdit, string, string) {
	fn := findEnclosingFunc(ctx, currLine)
	if fn == nil || fn.Body == nil {
		return nil, nil, "", "could not locate enclosing function"
	}
	if currLine < 1 || currLine > len(lines) {
		return nil, nil, "", "line out of range"
	}

	// Case 1: Indexed OriginSend slice variable (e.g. `sent[0].Amount`).
	var sliceVar string
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if sliceVar != "" {
			return false
		}
		idx, ok := n.(*ast.IndexExpr)
		if !ok {
			return true
		}
		line, _ := ctx.PositionOf(idx.Pos())
		if line != currLine {
			return true
		}
		if ident, ok := idx.X.(*ast.Ident); ok {
			sliceVar = ident.Name
			return false
		}
		return true
	})

	if sliceVar != "" {
		indent := leadingWhitespace(lines[currLine-1])
		guard := fmt.Sprintf(`if len(%s) != 1 || %s[0].Denom != "ugnot" || %s[0].Amount <= 0 { panic("invalid coin payment") }`, sliceVar, sliceVar, sliceVar)
		out := insertLineAt(lines, currLine-1, indent+guard)
		edits := []lineEdit{{kind: lineEditInsert, insertLine: currLine, count: 1}}
		return out, edits, fmt.Sprintf("inserted OriginSend() validation guard for `%s`", sliceVar), ""
	}

	// Case 2: AmountOf assigned to a variable on currLine (e.g. `amt := sent.AmountOf("ugnot")`).
	var amtVar string
	var amtEndLine int
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if amtVar != "" {
			return false
		}
		assign, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}
		startLine, _ := ctx.PositionOf(assign.Pos())
		if startLine != currLine {
			return true
		}
		for i, rhs := range assign.Rhs {
			call, ok := rhs.(*ast.CallExpr)
			if !ok {
				continue
			}
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "AmountOf" && i < len(assign.Lhs) {
				if ident, ok := assign.Lhs[i].(*ast.Ident); ok && ident.Name != "_" {
					amtVar = ident.Name
					amtEndLine, _ = ctx.PositionOf(assign.End())
					return false
				}
			}
		}
		return true
	})

	if amtVar != "" {
		indent := leadingWhitespace(lines[currLine-1])
		guard := fmt.Sprintf(`if %s <= 0 { panic("invalid coin payment") }`, amtVar)
		out := insertLineAt(lines, amtEndLine, indent+guard)
		edits := []lineEdit{{kind: lineEditInsert, insertLine: amtEndLine + 1, count: 1}}
		return out, edits, fmt.Sprintf("inserted positive amount check for `%s`", amtVar), ""
	}

	// Case 3: SendCoins() using unvalidated numeric parameter.
	if strings.Contains(finding.Message, "SendCoins()") {
		if param := extractQuotedWord(finding.Message); param != "" {
			indent := leadingWhitespace(lines[currLine-1])
			guard := fmt.Sprintf(`if %s <= 0 { panic("invalid amount") }`, param)
			out := insertLineAt(lines, currLine-1, indent+guard)
			edits := []lineEdit{{kind: lineEditInsert, insertLine: currLine, count: 1}}
			return out, edits, fmt.Sprintf("inserted positive amount check for `%s`", param), ""
		}
	}

	return nil, nil, "", "unsupported OriginSend()/SendCoins() pattern for auto-fix"
}

// -----------------------------------------------------------------------------
// AEG006: State mutation after SendCoins / external realm call (CEI)
// -----------------------------------------------------------------------------

func fixAEG006(ctx *analyzer.FileContext, lines []string, currLine int) ([]string, []lineEdit, string, string) {
	fn := findEnclosingFunc(ctx, currLine)
	if fn == nil || fn.Body == nil {
		return nil, nil, "", "could not locate enclosing function"
	}

	stmts, mutIdx := findInnermostStmtList(ctx, fn.Body, currLine)
	if stmts == nil || mutIdx <= 0 {
		return nil, nil, "", "could not locate preceding external call in the same block"
	}

	var externalCallers map[string]bool
	if ctx.Package != nil {
		externalCallers = ctx.Package.ExternalCallers
	}

	// Find the earliest preceding statement in the same block that performs an external call.
	extIdx := -1
	for i := 0; i < mutIdx; i++ {
		if stmtHasExternalCall(ctx, stmts[i], externalCallers) {
			extIdx = i
			break
		}
	}
	if extIdx < 0 {
		return nil, nil, "", "no preceding external call found in the same block"
	}

	extStart, _ := ctx.PositionOf(stmts[extIdx].Pos())
	mutStart, _ := ctx.PositionOf(stmts[mutIdx].Pos())
	mutEnd, _ := ctx.PositionOf(stmts[mutIdx].End())

	if extStart < 1 || mutStart <= extStart || mutEnd > len(lines) {
		return nil, nil, "", "cannot safely reorder overlapping statements"
	}

	mutLines := make([]string, mutEnd-mutStart+1)
	copy(mutLines, lines[mutStart-1:mutEnd])

	withoutMut := make([]string, 0, len(lines)-len(mutLines))
	withoutMut = append(withoutMut, lines[:mutStart-1]...)
	withoutMut = append(withoutMut, lines[mutEnd:]...)

	out := make([]string, 0, len(lines))
	out = append(out, withoutMut[:extStart-1]...)
	out = append(out, mutLines...)
	out = append(out, withoutMut[extStart-1:]...)

	edits := []lineEdit{{
		kind:       lineEditMoveUp,
		moveStart:  mutStart,
		moveEnd:    mutEnd,
		moveTarget: extStart,
	}}
	return out, edits, "moved state mutation before external call (Checks-Effects-Interactions)", ""
}

// -----------------------------------------------------------------------------
// AEG007: Unbounded Iterate / ReverseIterate / IterateByOffset callback
// -----------------------------------------------------------------------------

func fixAEG007(ctx *analyzer.FileContext, lines []string, currLine int) ([]string, []lineEdit, string, string) {
	fn := findEnclosingFunc(ctx, currLine)
	if fn == nil || fn.Body == nil {
		return nil, nil, "", "could not locate enclosing function"
	}

	var iterCall *ast.CallExpr
	var cbLit *ast.FuncLit

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if iterCall != nil {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		line, _ := ctx.PositionOf(call.Pos())
		if line != currLine {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if sel.Sel.Name != "Iterate" && sel.Sel.Name != "ReverseIterate" && sel.Sel.Name != "IterateByOffset" {
			return true
		}
		for _, arg := range call.Args {
			if lit, ok := arg.(*ast.FuncLit); ok && lit.Body != nil {
				iterCall = call
				cbLit = lit
				return false
			}
		}
		return true
	})

	if iterCall == nil || cbLit == nil {
		return nil, nil, "", "Iterate callback is not an inline function literal"
	}

	callStmtLine := currLine
	if stmts, idx := findInnermostStmtList(ctx, fn.Body, currLine); stmts != nil && idx >= 0 {
		callStmtLine, _ = ctx.PositionOf(stmts[idx].Pos())
	}

	cbLbraceLine, _ := ctx.PositionOf(cbLit.Body.Lbrace)
	cbRbraceLine, _ := ctx.PositionOf(cbLit.Body.Rbrace)
	if callStmtLine < 1 || cbLbraceLine < callStmtLine || cbLbraceLine > len(lines) {
		return nil, nil, "", "invalid Iterate callback bounds"
	}

	counterName := uniqueLocalName(fn.Body, "aegisIterCount")
	outerIndent := leadingWhitespace(lines[callStmtLine-1])
	initLine := fmt.Sprintf("%s%s := 0", outerIndent, counterName)
	guardStmt := fmt.Sprintf("if %s >= 50 { return true }; %s++", counterName, counterName)

	out := cloneLines(lines)
	var edits []lineEdit

	// 1. Insert guard inside callback body first (higher line number), then counter init before Iterate call.
	if cbLbraceLine == cbRbraceLine {
		lbraceCol := ctx.Fset.Position(cbLit.Body.Lbrace).Column
		raw := out[cbLbraceLine-1]
		if lbraceCol < 1 || lbraceCol > len(raw) {
			return nil, nil, "", "could not locate callback opening brace"
		}
		out[cbLbraceLine-1] = raw[:lbraceCol] + " " + guardStmt + ";" + raw[lbraceCol:]
	} else {
		cbIndent := bodyIndent(ctx, lines, cbLit.Body, callStmtLine)
		out = insertLineAt(out, cbLbraceLine, cbIndent+guardStmt)
		edits = append(edits, lineEdit{kind: lineEditInsert, insertLine: cbLbraceLine + 1, count: 1})
	}

	out = insertLineAt(out, callStmtLine-1, initLine)
	edits = append(edits, lineEdit{kind: lineEditInsert, insertLine: callStmtLine, count: 1})

	return out, edits, fmt.Sprintf("added bounded iteration counter `%s` (limit 50)", counterName), ""
}

// -----------------------------------------------------------------------------
// AEG008: panic(...) inside Render()
// -----------------------------------------------------------------------------

func fixAEG008(ctx *analyzer.FileContext, lines []string, currLine int) ([]string, []lineEdit, string, string) {
	fn := findEnclosingFunc(ctx, currLine)
	if fn == nil || fn.Body == nil || fn.Name.Name != "Render" {
		return nil, nil, "", "finding is not a panic() inside Render()"
	}

	var panicCall *ast.CallExpr
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if panicCall != nil {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		line, _ := ctx.PositionOf(call.Pos())
		if line != currLine {
			return true
		}
		if ident, ok := call.Fun.(*ast.Ident); ok && ident.Name == "panic" {
			panicCall = call
			return false
		}
		return true
	})

	if panicCall == nil {
		return nil, nil, "", "only panic() inside Render() can be auto-fixed"
	}

	startPos := ctx.Fset.Position(panicCall.Pos())
	endPos := ctx.Fset.Position(panicCall.End())
	if startPos.Line != currLine || endPos.Line != currLine {
		return nil, nil, "", "multi-line panic() call cannot be auto-fixed safely"
	}

	repl := `return "error"`
	if len(panicCall.Args) == 1 {
		if lit, ok := panicCall.Args[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
			if unquoted, err := strconv.Unquote(lit.Value); err == nil {
				repl = fmt.Sprintf("return %q", "error: "+unquoted)
			}
		}
	}

	raw := lines[currLine-1]
	startCol := startPos.Column - 1
	endCol := endPos.Column - 1
	if startCol < 0 || endCol > len(raw) || startCol >= endCol {
		return nil, nil, "", "could not determine panic() span"
	}

	out := cloneLines(lines)
	out[currLine-1] = raw[:startCol] + repl + raw[endCol:]
	return out, nil, fmt.Sprintf("replaced panic() in Render() with `%s`", repl), ""
}

// -----------------------------------------------------------------------------
// AEG009: Ignored error return `_` on fallible call
// -----------------------------------------------------------------------------

func fixAEG009(ctx *analyzer.FileContext, lines []string, currLine int) ([]string, []lineEdit, string, string) {
	fn := findEnclosingFunc(ctx, currLine)
	if fn == nil || fn.Body == nil {
		return nil, nil, "", "could not locate enclosing function"
	}

	var targetAssign *ast.AssignStmt
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if targetAssign != nil {
			return false
		}
		assign, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}
		line, _ := ctx.PositionOf(assign.Pos())
		if line != currLine {
			return true
		}
		if len(assign.Rhs) == 1 && len(assign.Lhs) >= 1 {
			lastLHS := assign.Lhs[len(assign.Lhs)-1]
			if ident, ok := lastLHS.(*ast.Ident); ok && ident.Name == "_" {
				targetAssign = assign
				return false
			}
		}
		return true
	})

	if targetAssign == nil {
		return nil, nil, "", "could not locate discarded error assignment"
	}

	lastLHS := targetAssign.Lhs[len(targetAssign.Lhs)-1].(*ast.Ident)
	lhsPos := ctx.Fset.Position(lastLHS.Pos())
	lhsEnd := ctx.Fset.Position(lastLHS.End())
	assignEndLine, _ := ctx.PositionOf(targetAssign.End())
	if lhsPos.Line != currLine || lhsEnd.Line != currLine {
		return nil, nil, "", "assignment spans multiple lines on LHS"
	}

	raw := lines[currLine-1]
	startCol := lhsPos.Column - 1
	endCol := lhsEnd.Column - 1
	if startCol < 0 || endCol > len(raw) || startCol >= endCol {
		return nil, nil, "", "could not locate blank identifier `_`"
	}

	out := cloneLines(lines)
	if len(targetAssign.Lhs) == 1 && targetAssign.Tok == token.ASSIGN {
		// `_ = fallible()` -> `err := fallible()` (or `err = fallible()` if err already exists in function).
		tokPos := ctx.Fset.Position(targetAssign.TokPos)
		if tokPos.Line == currLine && !identExistsInNode(fn.Body, "err") {
			tokCol := tokPos.Column - 1
			if tokCol >= endCol && tokCol < len(raw) && raw[tokCol] == '=' {
				out[currLine-1] = raw[:startCol] + "err" + raw[endCol:tokCol] + ":=" + raw[tokCol+1:]
			} else {
				out[currLine-1] = raw[:startCol] + "err" + raw[endCol:]
			}
		} else {
			out[currLine-1] = raw[:startCol] + "err" + raw[endCol:]
		}
	} else {
		// `val, _ := ...` -> `val, err := ...` or `val, _ = ...` -> `val, err = ...`
		out[currLine-1] = raw[:startCol] + "err" + raw[endCol:]
	}

	indent := leadingWhitespace(lines[currLine-1])
	checkLine := indent + `if err != nil { panic(err.Error()) }`
	out = insertLineAt(out, assignEndLine, checkLine)
	edits := []lineEdit{{kind: lineEditInsert, insertLine: assignEndLine + 1, count: 1}}

	return out, edits, "captured ignored error into `err` and added nil check", ""
}

// -----------------------------------------------------------------------------
// BuildDiff: LCS-based unified line diff with context
// -----------------------------------------------------------------------------

const diffContextLines = 3

// BuildDiff computes a unified line diff between original and fixed source using LCS.
func BuildDiff(original, fixed string) []DiffLine {
	if original == fixed {
		return []DiffLine{}
	}

	var origLines, fixedLines []string
	if original != "" {
		origLines = strings.Split(original, "\n")
	}
	if fixed != "" {
		fixedLines = strings.Split(fixed, "\n")
	}

	m, n := len(origLines), len(fixedLines)
	dp := make([][]int, m+1)
	for i := range dp {
		dp[i] = make([]int, n+1)
	}
	for i := m - 1; i >= 0; i-- {
		for j := n - 1; j >= 0; j-- {
			if origLines[i] == fixedLines[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}

	raw := make([]DiffLine, 0, m+n)
	i, j := 0, 0
	for i < m || j < n {
		if i < m && j < n && origLines[i] == fixedLines[j] {
			raw = append(raw, DiffLine{Kind: "context", Line: j + 1, Text: origLines[i]})
			i++
			j++
		} else if i < m && (j == n || dp[i+1][j] >= dp[i][j+1]) {
			raw = append(raw, DiffLine{Kind: "removed", Line: i + 1, Text: origLines[i]})
			i++
		} else {
			raw = append(raw, DiffLine{Kind: "added", Line: j + 1, Text: fixedLines[j]})
			j++
		}
	}

	keep := make([]bool, len(raw))
	for idx, dl := range raw {
		if dl.Kind == "context" {
			continue
		}
		lo := idx - diffContextLines
		if lo < 0 {
			lo = 0
		}
		hi := idx + diffContextLines
		if hi >= len(raw) {
			hi = len(raw) - 1
		}
		for k := lo; k <= hi; k++ {
			keep[k] = true
		}
	}

	out := make([]DiffLine, 0, len(raw))
	for idx, dl := range raw {
		if keep[idx] {
			out = append(out, dl)
		}
	}
	return out
}

// -----------------------------------------------------------------------------
// AST & line manipulation helpers
// -----------------------------------------------------------------------------

func cloneLines(lines []string) []string {
	out := make([]string, len(lines))
	copy(out, lines)
	return out
}

// insertLineAt inserts line at 0-based index idx (0 <= idx <= len(lines)).
func insertLineAt(lines []string, idx int, line string) []string {
	if idx < 0 {
		idx = 0
	}
	if idx > len(lines) {
		idx = len(lines)
	}
	out := make([]string, 0, len(lines)+1)
	out = append(out, lines[:idx]...)
	out = append(out, line)
	out = append(out, lines[idx:]...)
	return out
}

func leadingWhitespace(s string) string {
	i := 0
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return s[:i]
}

func bodyIndent(ctx *analyzer.FileContext, lines []string, body *ast.BlockStmt, fallbackLine int) string {
	lbraceLine, _ := ctx.PositionOf(body.Lbrace)
	if len(body.List) > 0 {
		firstLine, _ := ctx.PositionOf(body.List[0].Pos())
		if firstLine > lbraceLine && firstLine >= 1 && firstLine <= len(lines) {
			return leadingWhitespace(lines[firstLine-1])
		}
	}
	if fallbackLine >= 1 && fallbackLine <= len(lines) {
		return leadingWhitespace(lines[fallbackLine-1]) + "\t"
	}
	return "\t"
}

func findFuncDeclAtLine(ctx *analyzer.FileContext, line int) *ast.FuncDecl {
	for _, decl := range ctx.AST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		start, _ := ctx.PositionOf(fn.Pos())
		end, _ := ctx.PositionOf(fn.End())
		if start == line || (start <= line && line <= end) {
			return fn
		}
	}
	return nil
}

func findEnclosingFunc(ctx *analyzer.FileContext, line int) *ast.FuncDecl {
	for _, decl := range ctx.AST.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		start, _ := ctx.PositionOf(fn.Pos())
		end, _ := ctx.PositionOf(fn.End())
		if start <= line && line <= end {
			return fn
		}
	}
	return nil
}

func funcRealmParamName(fn *ast.FuncDecl) string {
	if fn.Type == nil || fn.Type.Params == nil {
		return ""
	}
	for _, field := range fn.Type.Params.List {
		if ident, ok := field.Type.(*ast.Ident); ok && ident.Name == "realm" {
			if len(field.Names) > 0 && field.Names[0].Name != "_" {
				return field.Names[0].Name
			}
			return "cur"
		}
	}
	return ""
}

func isCrossingStmt(stmt ast.Stmt) bool {
	es, ok := stmt.(*ast.ExprStmt)
	if !ok {
		return false
	}
	call, ok := es.X.(*ast.CallExpr)
	if !ok {
		return false
	}
	ident, ok := call.Fun.(*ast.Ident)
	return ok && ident.Name == "crossing" && len(call.Args) == 0
}

func findOriginCallerCallsOnLine(ctx *analyzer.FileContext, body *ast.BlockStmt, line int) []*ast.CallExpr {
	var calls []*ast.CallExpr
	ast.Inspect(body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "OriginCaller" {
			return true
		}
		callLine, _ := ctx.PositionOf(call.Pos())
		if callLine == line {
			calls = append(calls, call)
		}
		return true
	})
	return calls
}

func identsOnLine(ctx *analyzer.FileContext, body *ast.BlockStmt, line int) map[string]bool {
	out := make(map[string]bool)
	ast.Inspect(body, func(n ast.Node) bool {
		ident, ok := n.(*ast.Ident)
		if !ok {
			return true
		}
		l, _ := ctx.PositionOf(ident.Pos())
		if l == line {
			out[ident.Name] = true
		}
		return true
	})
	return out
}

func findTaintedOriginCallerAssignment(ctx *analyzer.FileContext, body *ast.BlockStmt, beforeLine int, referenced map[string]bool) (int, []*ast.CallExpr) {
	bestLine := 0
	var bestCalls []*ast.CallExpr

	ast.Inspect(body, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}
		line, _ := ctx.PositionOf(assign.Pos())
		if line >= beforeLine {
			return true
		}
		for i, rhs := range assign.Rhs {
			if i >= len(assign.Lhs) {
				break
			}
			lhsIdent, ok := assign.Lhs[i].(*ast.Ident)
			if !ok || !referenced[lhsIdent.Name] {
				continue
			}
			calls := findOriginCallerCallsInExpr(rhs)
			if len(calls) > 0 && line > bestLine {
				bestLine = line
				bestCalls = calls
			}
		}
		return true
	})
	return bestLine, bestCalls
}

func findOriginCallerCallsInExpr(expr ast.Expr) []*ast.CallExpr {
	var calls []*ast.CallExpr
	ast.Inspect(expr, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "OriginCaller" {
			calls = append(calls, call)
		}
		return true
	})
	return calls
}

func findInnermostStmtList(ctx *analyzer.FileContext, block *ast.BlockStmt, line int) ([]ast.Stmt, int) {
	if block == nil {
		return nil, -1
	}
	return findInnermostInSlice(ctx, block.List, line)
}

func findInnermostInSlice(ctx *analyzer.FileContext, stmts []ast.Stmt, line int) ([]ast.Stmt, int) {
	for i, stmt := range stmts {
		start, _ := ctx.PositionOf(stmt.Pos())
		end, _ := ctx.PositionOf(stmt.End())
		if line < start || line > end {
			continue
		}
		switch s := stmt.(type) {
		case *ast.IfStmt:
			if inner, idx := findInnermostStmtList(ctx, s.Body, line); inner != nil {
				return inner, idx
			}
			if s.Else != nil {
				switch e := s.Else.(type) {
				case *ast.BlockStmt:
					if inner, idx := findInnermostStmtList(ctx, e, line); inner != nil {
						return inner, idx
					}
				case *ast.IfStmt:
					if inner, idx := findInnermostInSlice(ctx, []ast.Stmt{e}, line); inner != nil {
						return inner, idx
					}
				}
			}
		case *ast.ForStmt:
			if inner, idx := findInnermostStmtList(ctx, s.Body, line); inner != nil {
				return inner, idx
			}
		case *ast.RangeStmt:
			if inner, idx := findInnermostStmtList(ctx, s.Body, line); inner != nil {
				return inner, idx
			}
		case *ast.BlockStmt:
			if inner, idx := findInnermostStmtList(ctx, s, line); inner != nil {
				return inner, idx
			}
		case *ast.SwitchStmt:
			for _, cc := range s.Body.List {
				if clause, ok := cc.(*ast.CaseClause); ok {
					if inner, idx := findInnermostInSlice(ctx, clause.Body, line); inner != nil {
						return inner, idx
					}
				}
			}
		}
		return stmts, i
	}
	return nil, -1
}

func stmtHasExternalCall(ctx *analyzer.FileContext, stmt ast.Stmt, externalCallers map[string]bool) bool {
	found := false
	ast.Inspect(stmt, func(n ast.Node) bool {
		if found {
			return false
		}
		if _, isLit := n.(*ast.FuncLit); isLit {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch fn := call.Fun.(type) {
		case *ast.Ident:
			if fn.Name == "SendCoins" || (externalCallers != nil && externalCallers[fn.Name]) {
				found = true
				return false
			}
		case *ast.SelectorExpr:
			if fn.Sel.Name == "SendCoins" {
				found = true
				return false
			}
			if pkgIdent, ok := fn.X.(*ast.Ident); ok {
				if impPath, exists := ctx.Imports[pkgIdent.Name]; exists && strings.HasPrefix(impPath, "gno.land/r/") {
					found = true
					return false
				}
			}
		}
		return true
	})
	return found
}

func identExistsInNode(root ast.Node, name string) bool {
	found := false
	ast.Inspect(root, func(n ast.Node) bool {
		if found {
			return false
		}
		if ident, ok := n.(*ast.Ident); ok && ident.Name == name {
			found = true
			return false
		}
		return true
	})
	return found
}

func uniqueLocalName(body *ast.BlockStmt, base string) string {
	if !identExistsInNode(body, base) {
		return base
	}
	for i := 2; ; i++ {
		cand := fmt.Sprintf("%s%d", base, i)
		if !identExistsInNode(body, cand) {
			return cand
		}
	}
}

func extractQuotedWord(s string) string {
	start := strings.IndexByte(s, '"')
	if start < 0 {
		return ""
	}
	end := strings.IndexByte(s[start+1:], '"')
	if end <= 0 {
		return ""
	}
	return s[start+1 : start+1+end]
}
