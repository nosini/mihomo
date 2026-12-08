package provider

import (
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"testing"
)

// RuleProviderSchema must reflect the same struct ParseRuleProvider decodes
// into.
func TestRuleProviderSchemaMatchesParser(t *testing.T) {
	wantType := parseRuleProviderType(t)
	schema, ok := RuleProviderSchema().(*ruleProviderSchema)
	if !ok {
		t.Fatalf("RuleProviderSchema is %T, want *ruleProviderSchema", RuleProviderSchema())
	}
	if got := reflect.TypeOf(schema).Elem().Name(); got != wantType {
		t.Fatalf("RuleProviderSchema type = %s, want %s", got, wantType)
	}
}

func parseRuleProviderType(t *testing.T) string {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "parse.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var fn *ast.FuncDecl
	for _, decl := range file.Decls {
		if f, ok := decl.(*ast.FuncDecl); ok && f.Name.Name == "ParseRuleProvider" {
			fn = f
			break
		}
	}
	if fn == nil {
		t.Fatal("ParseRuleProvider not found in parse.go")
	}

	wantType := ""
	ast.Inspect(fn.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok || len(call.Args) != 2 {
			return true
		}
		selector, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		ident, ok := selector.X.(*ast.Ident)
		if !ok || ident.Name != "decoder" || selector.Sel.Name != "Decode" {
			return true
		}
		wantType = ruleProviderDecodeTargetType(t, fn.Body, call.Args[1])
		return true
	})
	if wantType == "" {
		t.Fatal("ParseRuleProvider does not call decoder.Decode")
	}
	return wantType
}

func ruleProviderDecodeTargetType(t *testing.T, body ast.Node, arg ast.Expr) string {
	t.Helper()
	target := arg
	if unary, ok := target.(*ast.UnaryExpr); ok {
		target = unary.X
	}
	if lit, ok := target.(*ast.CompositeLit); ok {
		return ruleProviderExprString(lit.Type)
	}
	ident, ok := target.(*ast.Ident)
	if !ok {
		t.Fatalf("decoder.Decode target %v is not a variable", arg)
	}
	var typeName string
	ast.Inspect(body, func(node ast.Node) bool {
		assign, ok := node.(*ast.AssignStmt)
		if !ok || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
			return true
		}
		name, ok := assign.Lhs[0].(*ast.Ident)
		if !ok || name.Name != ident.Name {
			return true
		}
		rhs := assign.Rhs[0]
		if unary, ok := rhs.(*ast.UnaryExpr); ok {
			rhs = unary.X
		}
		if lit, ok := rhs.(*ast.CompositeLit); ok {
			typeName = ruleProviderExprString(lit.Type)
		}
		return true
	})
	if typeName == "" {
		t.Fatalf("no composite literal assignment for %q", ident.Name)
	}
	return typeName
}

func ruleProviderExprString(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return ruleProviderExprString(e.X) + "." + e.Sel.Name
	case *ast.StarExpr:
		return "*" + ruleProviderExprString(e.X)
	default:
		return ""
	}
}
