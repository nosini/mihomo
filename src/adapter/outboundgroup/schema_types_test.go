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
	// relay only returns an error; the table may only drop it if the parser
	// still decodes no option for it.
	relayType, relayHandled := want["relay"]
	if !relayHandled || relayType != "" {
		t.Fatalf("relay is no longer option-less in ParseProxyGroup (type %q)", relayType)
	}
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

// The schema hands every group type a copy of GroupCommonOption with the
// parser's defaults; drift there changes every variant at once.
func TestGroupCommonOptionDefaults(t *testing.T) {
	defaults := commonOptionDefaults(t)
	lazy, ok := defaults["Lazy"]
	if !ok || lazy != "true" {
		t.Fatalf("ParseProxyGroup defaults GroupCommonOption to %v, want Lazy: true", defaults)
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

	typeSwitch := findGroupTypeSwitch(t, fn.Body)
	result := make(map[string]string)
	for _, stmt := range typeSwitch.Body.List {
		clause, ok := stmt.(*ast.CaseClause)
		if !ok {
			continue
		}
		typeName := groupClauseDecodeType(t, clause.Body)
		for _, expr := range clause.List {
			name := groupStringCase(t, expr)
			result[name] = typeName
		}
	}
	return result
}

// commonOptionDefaults reads the GroupCommonOption composite literal
// ParseProxyGroup seeds its decode with.
func commonOptionDefaults(t *testing.T) map[string]string {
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
	defaults := map[string]string{}
	ast.Inspect(fn.Body, func(node ast.Node) bool {
		assign, ok := node.(*ast.AssignStmt)
		if !ok || len(assign.Rhs) != 1 {
			return true
		}
		lit, ok := assign.Rhs[0].(*ast.CompositeLit)
		if !ok {
			return true
		}
		if groupExprString(lit.Type) != "GroupCommonOption" {
			return true
		}
		for _, element := range lit.Elts {
			keyValue, ok := element.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			defaults[groupExprString(keyValue.Key)] = groupExprString(keyValue.Value)
		}
		return false
	})
	return defaults
}

// findGroupTypeSwitch returns the switch on groupOption.Type, failing when
// the parser no longer has one.
func findGroupTypeSwitch(t *testing.T, body ast.Node) *ast.SwitchStmt {
	t.Helper()
	var found *ast.SwitchStmt
	ast.Inspect(body, func(node ast.Node) bool {
		switchStmt, ok := node.(*ast.SwitchStmt)
		if !ok {
			return true
		}
		selector, ok := switchStmt.Tag.(*ast.SelectorExpr)
		if !ok || groupExprString(selector.X) != "groupOption" || selector.Sel.Name != "Type" {
			return true
		}
		found = switchStmt
		return false
	})
	if found == nil {
		t.Fatal("no switch on groupOption.Type in ParseProxyGroup")
	}
	return found
}

// groupStringCase requires a string literal case expression, so a constant or
// computed case cannot slip past the drift check.
func groupStringCase(t *testing.T, expr ast.Expr) string {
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

func groupClauseDecodeType(t *testing.T, caseBody []ast.Stmt) string {
	t.Helper()
	for _, stmt := range caseBody {
		var typeName string
		ast.Inspect(stmt, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok || !isGroupDecodeCall(call) || typeName != "" {
				return true
			}
			typeName = groupDecodeTargetType(t, caseBody, call.Args[1])
			return true
		})
		if typeName != "" {
			return normalizeGroupType(typeName)
		}
	}
	return ""
}

// isGroupDecodeCall reports whether call is decoder.Decode(...).
func isGroupDecodeCall(call *ast.CallExpr) bool {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || len(call.Args) != 2 {
		return false
	}
	ident, ok := selector.X.(*ast.Ident)
	return ok && ident.Name == "decoder" && selector.Sel.Name == "Decode"
}

// groupDecodeTargetType resolves the Go type name of the value passed to
// decoder.Decode, following the variable's assignment within the clause.
func groupDecodeTargetType(t *testing.T, caseBody []ast.Stmt, arg ast.Expr) string {
	t.Helper()
	target := arg
	if unary, ok := target.(*ast.UnaryExpr); ok {
		target = unary.X
	}
	if lit, ok := target.(*ast.CompositeLit); ok {
		return groupExprString(lit.Type)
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
			if lit, ok := rhs.(*ast.CompositeLit); ok {
				typeName = groupExprString(lit.Type)
			}
			return true
		})
	}
	if typeName == "" {
		t.Fatalf("no composite literal assignment for %q in the clause", ident.Name)
	}
	return typeName
}

func normalizeGroupType(name string) string {
	if strings.Contains(name, ".") {
		return strings.TrimPrefix(name, "*")
	}
	return "outboundgroup." + strings.TrimPrefix(name, "*")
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
