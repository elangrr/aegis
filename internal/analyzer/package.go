package analyzer

import (
	"go/ast"
	"go/token"
	"strings"
)

var pkgAuthCheckKeywords = []string{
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

var pkgMutatingMethods = map[string]bool{
	"Set":    true,
	"Remove": true,
	"Delete": true,
	"Append": true,
}

// BuildPackageContext aggregates cross-file package variables, functions, and transitive call-graph
// properties across all .gno files in a package directory.
func BuildPackageContext(dir string, files []*FileContext) *PackageContext {
	pkg := &PackageContext{
		Dir:             dir,
		Files:           files,
		PackageVars:     make(map[string]bool),
		Functions:       make(map[string]*ast.FuncDecl),
		AuthHelpers:     make(map[string]bool),
		ExternalCallers: make(map[string]bool),
		StateMutators:   make(map[string]bool),
	}

	funcFiles := make(map[string]*FileContext)
	isRealm := false

	for _, f := range files {
		if f == nil {
			continue
		}
		f.Package = pkg
		if f.IsRealm {
			isRealm = true
		}
		if f.AST == nil {
			continue
		}
		for _, decl := range f.AST.Decls {
			switch d := decl.(type) {
			case *ast.GenDecl:
				if d.Tok != token.VAR {
					continue
				}
				for _, spec := range d.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					for _, ident := range vs.Names {
						if ident.Name != "_" {
							pkg.PackageVars[ident.Name] = true
						}
					}
				}
			case *ast.FuncDecl:
				if d.Recv != nil || d.Name == nil || d.Name.Name == "_" {
					continue
				}
				pkg.Functions[d.Name.Name] = d
				funcFiles[d.Name.Name] = f
			}
		}
	}

	// If any file in the package is a realm, all sibling files belong to the same realm.
	if isRealm {
		for _, f := range files {
			if f != nil {
				f.IsRealm = true
			}
		}
	}

	callGraph := make(map[string]map[string]bool, len(pkg.Functions))

	for name, fn := range pkg.Functions {
		if fn.Body == nil {
			continue
		}
		locals := pkgCollectLocalVars(fn)

		callees := make(map[string]bool)
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if ident, ok := call.Fun.(*ast.Ident); ok && pkg.Functions[ident.Name] != nil && !locals[ident.Name] {
				callees[ident.Name] = true
			}
			return true
		})
		if len(callees) > 0 {
			callGraph[name] = callees
		}

		if pkgHasDirectAuthCheck(fn.Body) {
			pkg.AuthHelpers[name] = true
		}
		if pkgHasDirectExternalCall(fn.Body, funcFiles[name]) {
			pkg.ExternalCallers[name] = true
		}
		if pkgHasDirectStateMutation(fn.Body, pkg.PackageVars, locals) {
			pkg.StateMutators[name] = true
		}
	}

	pkgPropagateCallGraph(callGraph, pkg.AuthHelpers)
	pkgPropagateCallGraph(callGraph, pkg.ExternalCallers)
	pkgPropagateCallGraph(callGraph, pkg.StateMutators)

	return pkg
}

func pkgPropagateCallGraph(callGraph map[string]map[string]bool, set map[string]bool) {
	changed := true
	for changed {
		changed = false
		for caller, callees := range callGraph {
			if set[caller] {
				continue
			}
			for callee := range callees {
				if set[callee] {
					set[caller] = true
					changed = true
					break
				}
			}
		}
	}
}

func pkgCollectLocalVars(fn *ast.FuncDecl) map[string]bool {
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
	if fn.Type != nil {
		addFields(fn.Type.Params)
		addFields(fn.Type.Results)
	}
	if fn.Body == nil {
		return locals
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

func pkgRootIdent(expr ast.Expr) *ast.Ident {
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

func pkgHasDirectAuthCheck(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		switch node := n.(type) {
		case *ast.Ident:
			lower := strings.ToLower(node.Name)
			for _, kw := range pkgAuthCheckKeywords {
				if strings.Contains(lower, kw) {
					found = true
					return false
				}
			}
		case *ast.SelectorExpr:
			lowerSel := strings.ToLower(node.Sel.Name)
			for _, kw := range pkgAuthCheckKeywords {
				if strings.Contains(lowerSel, kw) {
					found = true
					return false
				}
			}
		case *ast.BinaryExpr:
			if node.Op == token.EQL || node.Op == token.NEQ {
				if pkgExprMentionsCaller(node.X) || pkgExprMentionsCaller(node.Y) {
					found = true
					return false
				}
			}
		}
		return true
	})
	return found
}

func pkgExprMentionsCaller(expr ast.Expr) bool {
	ident := pkgRootIdent(expr)
	if ident == nil {
		return false
	}
	return strings.Contains(strings.ToLower(ident.Name), "caller")
}

func pkgHasDirectExternalCall(body *ast.BlockStmt, f *FileContext) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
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
			if fn.Name == "SendCoins" {
				found = true
				return false
			}
		case *ast.SelectorExpr:
			if fn.Sel.Name == "SendCoins" {
				found = true
				return false
			}
			if f != nil {
				if pkgIdent, ok := fn.X.(*ast.Ident); ok {
					if impPath, ok := f.Imports[pkgIdent.Name]; ok && strings.HasPrefix(impPath, "gno.land/r/") {
						found = true
						return false
					}
				}
			}
		}
		return true
	})
	return found
}

func pkgHasDirectStateMutation(body *ast.BlockStmt, pkgVars, localVars map[string]bool) bool {
	if len(pkgVars) == 0 {
		return false
	}
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		switch node := n.(type) {
		case *ast.AssignStmt:
			if node.Tok == token.DEFINE {
				return true
			}
			for _, lhs := range node.Lhs {
				if root := pkgRootIdent(lhs); root != nil && pkgVars[root.Name] && !localVars[root.Name] {
					found = true
					return false
				}
			}
		case *ast.IncDecStmt:
			if root := pkgRootIdent(node.X); root != nil && pkgVars[root.Name] && !localVars[root.Name] {
				found = true
				return false
			}
		case *ast.CallExpr:
			switch fn := node.Fun.(type) {
			case *ast.SelectorExpr:
				if pkgMutatingMethods[fn.Sel.Name] {
					if root := pkgRootIdent(fn.X); root != nil && pkgVars[root.Name] && !localVars[root.Name] {
						found = true
						return false
					}
				}
			case *ast.Ident:
				if fn.Name == "delete" && len(node.Args) >= 1 {
					if root := pkgRootIdent(node.Args[0]); root != nil && pkgVars[root.Name] && !localVars[root.Name] {
						found = true
						return false
					}
				}
			}
		}
		return true
	})
	return found
}
