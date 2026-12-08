package provider

import (
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"testing"
)

// ProxyProviderSchema must reflect the same struct ParseProxyProvider
// decodes into, seeded with the parser's defaults.
func TestProxyProviderSchemaMatchesParser(t *testing.T) {
	wantType, wantLazy := parseProxyProviderDefaults(t)
	schema, ok := ProxyProviderSchema().(*proxyProviderSchema)
	if !ok {
		t.Fatalf("ProxyProviderSchema is %T, want *proxyProviderSchema", ProxyProviderSchema())
	}
	if got := reflect.TypeOf(schema).Elem().Name(); got != wantType {
		t.Fatalf("ProxyProviderSchema type = %s, want %s", got, wantType)
	}
	if schema.HealthCheck.Lazy != wantLazy {
		t.Fatalf("ProxyProviderSchema health-check lazy = %v, want %v", schema.HealthCheck.Lazy, wantLazy)
	}
}

// parseProxyProviderDefaults reads the option type ParseProxyProvider
// decodes into and the health-check defaults its composite literal seeds.
func parseProxyProviderDefaults(t *testing.T) (string, bool) {
	t.Helper()
	file := parseProviderFile(t, "parser.go", "ParseProxyProvider")

	wantType := ""
	lazy := false
	ast.Inspect(file, func(node ast.Node) bool {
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
		wantType = providerDecodeTargetType(t, file, call.Args[1])
		return true
	})
	if wantType == "" {
		t.Fatal("ParseProxyProvider does not call decoder.Decode")
	}

	// The parser seeds its schema value with the same defaults the schema
	// must copy.
	ast.Inspect(file, func(node ast.Node) bool {
		assign, ok := node.(*ast.AssignStmt)
		if !ok || len(assign.Rhs) != 1 {
			return true
		}
		rhs := assign.Rhs[0]
		if unary, ok := rhs.(*ast.UnaryExpr); ok {
			rhs = unary.X
		}
		lit, ok := rhs.(*ast.CompositeLit)
		if !ok || providerExprString(lit.Type) != wantType {
			return true
		}
		for _, element := range lit.Elts {
			keyValue, ok := element.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			key, ok := keyValue.Key.(*ast.Ident)
			if !ok || key.Name != "HealthCheck" {
				continue
			}
			healthCheck, ok := keyValue.Value.(*ast.CompositeLit)
			if !ok {
				continue
			}
			for _, field := range healthCheck.Elts {
				fieldValue, ok := field.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				name, _ := fieldValue.Key.(*ast.Ident)
				value, ok := fieldValue.Value.(*ast.Ident)
				if ok && name != nil && name.Name == "Lazy" {
					lazy = value.Name == "true"
				}
			}
		}
		return true
	})
	return wantType, lazy
}

func parseProviderFile(t *testing.T, fileName, funcName string) *ast.FuncDecl {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, fileName, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, decl := range file.Decls {
		if f, ok := decl.(*ast.FuncDecl); ok && f.Name.Name == funcName {
			return f
		}
	}
	t.Fatalf("%s not found in %s", funcName, fileName)
	return nil
}

func providerDecodeTargetType(t *testing.T, body ast.Node, arg ast.Expr) string {
	t.Helper()
	target := arg
	if unary, ok := target.(*ast.UnaryExpr); ok {
		target = unary.X
	}
	if lit, ok := target.(*ast.CompositeLit); ok {
		return providerExprString(lit.Type)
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
			typeName = providerExprString(lit.Type)
		}
		return true
	})
	if typeName == "" {
		t.Fatalf("no composite literal assignment for %q", ident.Name)
	}
	return typeName
}

func providerExprString(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return providerExprString(e.X) + "." + e.Sel.Name
	case *ast.StarExpr:
		return "*" + providerExprString(e.X)
	default:
		return ""
	}
}
