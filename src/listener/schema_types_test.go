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

// ListenerOptionTypes hand-copies the defaults each parser case seeds its
// option with; a key the table forgot or no longer initialises shows up here.
func TestListenerOptionDefaultsMatchParser(t *testing.T) {
	parserDefaults := parseListenerDefaults(t)
	if len(parserDefaults) == 0 {
		t.Fatal("no listener defaults found in ParseListener")
	}
	for _, option := range ListenerOptionTypes() {
		want, ok := parserDefaults[option.Name]
		if !ok {
			continue
		}
		value := reflect.ValueOf(option.Value)
		for value.Kind() == reflect.Pointer {
			if value.IsNil() {
				break
			}
			value = value.Elem()
		}
		got := nonZeroFields(value)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s defaults = %v, want %v", option.Name, got, want)
		}
	}
}

func parseListenerCases(t *testing.T) map[string]string {
	t.Helper()
	fn := findParseListener(t)
	constructors := listenerConstructorTypes(t)

	typeSwitch := findListenerTypeSwitch(t, fn.Body)
	result := make(map[string]string)
	for _, stmt := range typeSwitch.Body.List {
		clause, ok := stmt.(*ast.CaseClause)
		if !ok {
			continue
		}
		typeName := listenerCaseType(t, fn.Body, clause.Body, constructors)
		for _, expr := range clause.List {
			name := listenerStringCase(t, expr)
			result[name] = typeName
		}
	}
	return result
}

// parseListenerDefaults maps each case name to the keys its option composite
// literal initialises, the defaults the schema must copy.
func parseListenerDefaults(t *testing.T) map[string][]string {
	t.Helper()
	fn := findParseListener(t)
	constructors := listenerConstructorTypes(t)

	typeSwitch := findListenerTypeSwitch(t, fn.Body)
	result := make(map[string][]string)
	for _, stmt := range typeSwitch.Body.List {
		clause, ok := stmt.(*ast.CaseClause)
		if !ok {
			continue
		}
		keys := listenerCaseDefaultKeys(t, fn.Body, clause.Body, constructors)
		if keys == nil {
			continue
		}
		for _, expr := range clause.List {
			result[listenerStringCase(t, expr)] = keys
		}
	}
	return result
}

func findParseListener(t *testing.T) *ast.FuncDecl {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "parse.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, decl := range file.Decls {
		if f, ok := decl.(*ast.FuncDecl); ok && f.Name.Name == "ParseListener" {
			return f
		}
	}
	t.Fatal("ParseListener not found in parse.go")
	return nil
}

// findListenerTypeSwitch returns the switch on proxyType, failing when the
// parser no longer has one.
func findListenerTypeSwitch(t *testing.T, body ast.Node) *ast.SwitchStmt {
	t.Helper()
	var found *ast.SwitchStmt
	ast.Inspect(body, func(node ast.Node) bool {
		switchStmt, ok := node.(*ast.SwitchStmt)
		if !ok {
			return true
		}
		ident, ok := switchStmt.Tag.(*ast.Ident)
		if !ok || ident.Name != "proxyType" {
			return true
		}
		found = switchStmt
		return false
	})
	if found == nil {
		t.Fatal("no switch on proxyType in ParseListener")
	}
	return found
}

// listenerStringCase requires a string literal case expression, so a
// constant or computed case cannot slip past the drift check.
func listenerStringCase(t *testing.T, expr ast.Expr) string {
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

func listenerCaseType(t *testing.T, body ast.Node, caseBody []ast.Stmt, constructors map[string]string) string {
	t.Helper()
	return listenerCaseInfo(t, caseBody, constructors).typeName
}

// listenerCaseDefaultKeys reports the keys the case's option composite
// literal initialises, or nil when the option comes from a constructor whose
// initialisation the test cannot read.
func listenerCaseDefaultKeys(t *testing.T, body ast.Node, caseBody []ast.Stmt, constructors map[string]string) []string {
	t.Helper()
	info := listenerCaseInfo(t, caseBody, constructors)
	if !info.fromLiteral {
		return nil
	}
	sort.Strings(info.keys)
	return info.keys
}

type listenerCaseInfoResult struct {
	typeName    string
	keys        []string
	fromLiteral bool
}

func listenerCaseInfo(t *testing.T, caseBody []ast.Stmt, constructors map[string]string) listenerCaseInfoResult {
	t.Helper()
	for _, stmt := range caseBody {
		var result listenerCaseInfoResult
		ast.Inspect(stmt, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok || !isListenerDecodeCall(call) || result.typeName != "" {
				return true
			}
			keys, typeName, fromLiteral := listenerDecodeLiteral(t, caseBody, call.Args[1], constructors)
			result.typeName = normalizeListenerType(typeName, constructors)
			result.keys = keys
			result.fromLiteral = fromLiteral
			return true
		})
		if result.typeName != "" {
			return result
		}
	}
	return listenerCaseInfoResult{}
}

// listenerDecodeLiteral resolves the type of the value passed to
// decoder.Decode and, when that value comes from a composite literal, the
// keys that literal initialises.
func listenerDecodeLiteral(t *testing.T, caseBody []ast.Stmt, arg ast.Expr, constructors map[string]string) ([]string, string, bool) {
	t.Helper()
	target := arg
	if unary, ok := target.(*ast.UnaryExpr); ok {
		target = unary.X
	}
	if lit, ok := target.(*ast.CompositeLit); ok {
		return literalKeys(lit), listenerExprString(lit.Type), true
	}
	ident, ok := target.(*ast.Ident)
	if !ok {
		t.Fatalf("decoder.Decode target %v is not a variable", arg)
	}
	var keys []string
	var typeName string
	fromLiteral := false
	for _, stmt := range caseBody {
		ast.Inspect(stmt, func(node ast.Node) bool {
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
			switch value := rhs.(type) {
			case *ast.CompositeLit:
				keys = literalKeys(value)
				typeName = listenerExprString(value.Type)
				fromLiteral = true
			case *ast.CallExpr:
				callName := listenerExprString(value.Fun)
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
	return keys, typeName, fromLiteral
}

func literalKeys(lit *ast.CompositeLit) []string {
	var keys []string
	for _, element := range lit.Elts {
		keyValue, ok := element.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if key, ok := keyValue.Key.(*ast.Ident); ok {
			keys = append(keys, key.Name)
		}
	}
	return keys
}

// isListenerDecodeCall reports whether call is decoder.Decode(...).
func isListenerDecodeCall(call *ast.CallExpr) bool {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || len(call.Args) != 2 {
		return false
	}
	ident, ok := selector.X.(*ast.Ident)
	return ok && ident.Name == "decoder" && selector.Sel.Name == "Decode"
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
			// Only plain constructors; methods on option structs would
			// shadow the constructor names.
			if !ok || fn.Recv != nil || fn.Type.Results == nil || len(fn.Type.Results.List) != 1 {
				continue
			}
			result[fn.Name.Name] = strings.TrimPrefix(listenerExprString(fn.Type.Results.List[0].Type), "*")
		}
	}
	return result
}

// nonZeroFields lists the exported fields the value initialises to non-zero.
func nonZeroFields(value reflect.Value) []string {
	var fields []string
	if !value.IsValid() || value.Kind() != reflect.Struct {
		return nil
	}
	valueType := value.Type()
	for i := 0; i < valueType.NumField(); i++ {
		field := valueType.Field(i)
		if !field.IsExported() || field.Anonymous {
			continue
		}
		if !value.Field(i).IsZero() {
			fields = append(fields, field.Name)
		}
	}
	sort.Strings(fields)
	return fields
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
