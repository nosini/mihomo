package adapter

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

func TestProxyOptionTypesMatchParser(t *testing.T) {
	want, postSwitch := parseProxyCases(t)
	got := make(map[string]string, len(ProxyOptionTypes()))
	for _, option := range ProxyOptionTypes() {
		tp := reflect.TypeOf(option.Value)
		for tp.Kind() == reflect.Pointer {
			tp = tp.Elem()
		}
		if _, exists := got[option.Name]; exists {
			t.Fatalf("duplicate proxy type %q", option.Name)
		}
		got[option.Name] = tp.String()
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("proxy option table differs from ParseProxy\n got: %v\nwant: %v", sortedMap(got), sortedMap(want))
	}
	// After the switch ParseProxy decodes a sing-mux option for every proxy
	// type; the schema wires that type into every variant.
	if !reflect.DeepEqual(postSwitch, []string{"outbound.SingMuxOption"}) {
		t.Fatalf("options decoded outside the type switch = %v, want [outbound.SingMuxOption]", postSwitch)
	}
}

func parseProxyCases(t *testing.T) (map[string]string, []string) {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "parser.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var fn *ast.FuncDecl
	for _, decl := range file.Decls {
		if f, ok := decl.(*ast.FuncDecl); ok && f.Name.Name == "ParseProxy" {
			fn = f
			break
		}
	}
	if fn == nil {
		t.Fatal("ParseProxy not found in parser.go")
	}

	typeSwitch := findTypeSwitch(t, fn.Body, "proxyType")
	result := make(map[string]string)
	for _, stmt := range typeSwitch.Body.List {
		clause, ok := stmt.(*ast.CaseClause)
		if !ok {
			continue
		}
		typeName := clauseDecodeType(t, clause.Body, nil)
		for _, expr := range clause.List {
			name := stringCase(t, expr)
			result[name] = typeName
		}
	}

	// Option structs the parser decodes outside the switch; a new one must
	// be wired into every proxy schema by hand.
	var postSwitch []string
	ast.Inspect(fn.Body, func(node ast.Node) bool {
		if node == ast.Node(typeSwitch) {
			return false
		}
		call, ok := node.(*ast.CallExpr)
		if !ok || !isDecodeCall(call) {
			return true
		}
		postSwitch = append(postSwitch, decodeTargetType(t, fn.Body.List, call.Args[1], nil))
		return true
	})
	sort.Strings(postSwitch)
	return result, postSwitch
}

// findTypeSwitch returns the switch statement switching on the named
// variable, failing when the parser no longer has one.
func findTypeSwitch(t *testing.T, body ast.Node, name string) *ast.SwitchStmt {
	t.Helper()
	var found *ast.SwitchStmt
	ast.Inspect(body, func(node ast.Node) bool {
		switchStmt, ok := node.(*ast.SwitchStmt)
		if !ok {
			return true
		}
		ident, ok := switchStmt.Tag.(*ast.Ident)
		if !ok || ident.Name != name {
			return true
		}
		found = switchStmt
		return false
	})
	if found == nil {
		t.Fatalf("no switch on %q in the parser", name)
	}
	return found
}

// stringCase requires a string literal case expression, so a constant or
// computed case cannot slip past the drift check.
func stringCase(t *testing.T, expr ast.Expr) string {
	t.Helper()
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		t.Fatalf("case expression %v is not a string literal", expr)
	}
	name, err := strconv.Unquote(lit.Value)
	if err != nil {
		t.Fatal(err)
	}
	return name
}

// clauseDecodeType returns the option type the clause hands to
// decoder.Decode.
func clauseDecodeType(t *testing.T, caseBody []ast.Stmt, constructors map[string]string) string {
	t.Helper()
	for _, stmt := range caseBody {
		var typeName string
		ast.Inspect(stmt, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok || !isDecodeCall(call) || typeName != "" {
				return true
			}
			typeName = decodeTargetType(t, caseBody, call.Args[1], constructors)
			return true
		})
		if typeName != "" {
			return typeName
		}
	}
	return ""
}

// isDecodeCall reports whether call is decoder.Decode(...).
func isDecodeCall(call *ast.CallExpr) bool {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || len(call.Args) != 2 {
		return false
	}
	ident, ok := selector.X.(*ast.Ident)
	return ok && ident.Name == "decoder" && selector.Sel.Name == "Decode"
}

// decodeTargetType resolves the Go type name of the value passed to
// decoder.Decode, following the variable's assignment within the clause. A
// value built by a constructor resolves through constructors.
func decodeTargetType(t *testing.T, caseBody []ast.Stmt, arg ast.Expr, constructors map[string]string) string {
	t.Helper()
	target := arg
	if unary, ok := target.(*ast.UnaryExpr); ok {
		target = unary.X
	}
	if lit, ok := target.(*ast.CompositeLit); ok {
		return exprString(lit.Type)
	}
	ident, ok := target.(*ast.Ident)
	if !ok {
		t.Fatalf("decoder.Decode target %v is not a variable", arg)
	}
	var typeName string
	for _, stmt := range caseBody {
		ast.Inspect(stmt, func(node ast.Node) bool {
			assign, ok := node.(*ast.AssignStmt)
			if !ok || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 || typeName != "" {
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
			switch value := rhs.(type) {
			case *ast.CompositeLit:
				typeName = exprString(value.Type)
			case *ast.CallExpr:
				callName := exprString(value.Fun)
				if dot := strings.LastIndex(callName, "."); dot >= 0 {
					callName = callName[dot+1:]
				}
				typeName = constructors[callName]
			}
			return true
		})
	}
	if typeName == "" {
		t.Fatalf("no assignment builds the value decoded into %q", ident.Name)
	}
	return typeName
}

func exprString(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return exprString(e.X) + "." + e.Sel.Name
	case *ast.StarExpr:
		return "*" + exprString(e.X)
	default:
		return ""
	}
}

func sortedMap(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key+"="+m[key])
	}
	sort.Strings(keys)
	return keys
}
