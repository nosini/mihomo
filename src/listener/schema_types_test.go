package listener

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
)

func TestListenerOptionTypesMatchParser(t *testing.T) {
	want := parseListenerCases(t)
	got := make(map[string]string, len(ListenerOptionTypes()))
	for _, option := range ListenerOptionTypes() {
		tp := reflect.TypeOf(option.Value)
		for tp.Kind() == reflect.Pointer {
			tp = tp.Elem()
		}
		if _, exists := got[option.Name]; exists {
			t.Fatalf("duplicate listener type %q", option.Name)
		}
		got[option.Name] = tp.String()
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("listener option table differs from ParseListener\n got: %v\nwant: %v", sortedListenerMap(got), sortedListenerMap(want))
	}
}

func parseListenerCases(t *testing.T) map[string]string {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "parse.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var fn *ast.FuncDecl
	for _, decl := range file.Decls {
		if f, ok := decl.(*ast.FuncDecl); ok && f.Name.Name == "ParseListener" {
			fn = f
			break
		}
	}
	if fn == nil {
		t.Fatal("ParseListener not found in parse.go")
	}

	constructorTypes := listenerConstructorTypes(t)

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
			typeName := listenerCaseType(clause.Body, constructorTypes)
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

func listenerConstructorTypes(t *testing.T) map[string]string {
	t.Helper()
	result := make(map[string]string)
	files, err := filepath.Glob("inbound/*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, name := range files {
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Type.Results == nil || len(fn.Type.Results.List) != 1 {
				continue
			}
			result[fn.Name.Name] = strings.TrimPrefix(listenerExprString(fn.Type.Results.List[0].Type), "*")
		}
	}
	return result
}

func listenerCaseType(body []ast.Stmt, constructors map[string]string) string {
	for _, stmt := range body {
		assign, ok := stmt.(*ast.AssignStmt)
		if !ok || len(assign.Rhs) != 1 {
			continue
		}
		expr := assign.Rhs[0]
		if unary, ok := expr.(*ast.UnaryExpr); ok {
			expr = unary.X
		}
		switch e := expr.(type) {
		case *ast.CompositeLit:
			return normalizeListenerType(listenerExprString(e.Type), constructors)
		case *ast.CallExpr:
			name := listenerExprString(e.Fun)
			if dot := strings.LastIndex(name, "."); dot >= 0 {
				name = name[dot+1:]
			}
			return normalizeListenerType(constructors[name], constructors)
		}
	}
	return ""
}

func normalizeListenerType(name string, constructors map[string]string) string {
	if name == "" {
		return ""
	}
	if resolved, ok := constructors[name]; ok {
		name = resolved
	}
	name = strings.TrimPrefix(name, "*")
	if strings.HasPrefix(name, "IN.") {
		name = "inbound." + strings.TrimPrefix(name, "IN.")
	} else if !strings.Contains(name, ".") {
		name = "inbound." + name
	}
	return name
}

func listenerExprString(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return listenerExprString(e.X) + "." + e.Sel.Name
	case *ast.StarExpr:
		return "*" + listenerExprString(e.X)
	default:
		return ""
	}
}

func sortedListenerMap(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key+"="+m[key])
	}
	sort.Strings(keys)
	return keys
}
