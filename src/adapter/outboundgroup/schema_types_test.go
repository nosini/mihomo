package outboundgroup

import (
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
)

func TestProxyGroupOptionTypesMatchParser(t *testing.T) {
	want := parseGroupCases(t)
	delete(want, "relay")
	got := make(map[string]string, len(ProxyGroupOptionTypes()))
	for _, option := range ProxyGroupOptionTypes() {
		tp := reflect.TypeOf(option.Value)
		for tp.Kind() == reflect.Pointer {
			tp = tp.Elem()
		}
		if _, exists := got[option.Name]; exists {
			t.Fatalf("duplicate group type %q", option.Name)
		}
		got[option.Name] = tp.String()
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("proxy group option table differs from ParseProxyGroup\n got: %v\nwant: %v", sortedGroupMap(got), sortedGroupMap(want))
	}
}

func parseGroupCases(t *testing.T) map[string]string {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "parser.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var fn *ast.FuncDecl
	for _, decl := range file.Decls {
		if f, ok := decl.(*ast.FuncDecl); ok && f.Name.Name == "ParseProxyGroup" {
			fn = f
			break
		}
	}
	if fn == nil {
		t.Fatal("ParseProxyGroup not found in parser.go")
	}

	result := make(map[string]string)
	ast.Inspect(fn.Body, func(node ast.Node) bool {
		switchStmt, ok := node.(*ast.SwitchStmt)
		if !ok {
			return true
		}
		for _, stmt := range switchStmt.Body.List {
			clause, ok := stmt.(*ast.CaseClause)
			if !ok {
				continue
			}
			typeName := groupCompositeType(clause.Body)
			if typeName != "" && !strings.Contains(typeName, ".") {
				typeName = "outboundgroup." + typeName
			}
			for _, expr := range clause.List {
				lit, ok := expr.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					continue
				}
				name, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Fatal(err)
				}
				result[name] = typeName
			}
		}
		return false
	})
	return result
}

func groupCompositeType(body []ast.Stmt) string {
	for _, stmt := range body {
		assign, ok := stmt.(*ast.AssignStmt)
		if !ok || len(assign.Rhs) != 1 {
			continue
		}
		expr := assign.Rhs[0]
		if unary, ok := expr.(*ast.UnaryExpr); ok {
			expr = unary.X
		}
		lit, ok := expr.(*ast.CompositeLit)
		if !ok {
			continue
		}
		return groupExprString(lit.Type)
	}
	return ""
}

func groupExprString(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return groupExprString(e.X) + "." + e.Sel.Name
	case *ast.StarExpr:
		return "*" + groupExprString(e.X)
	default:
		return ""
	}
}

func sortedGroupMap(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key+"="+m[key])
	}
	sort.Strings(keys)
	return keys
}
