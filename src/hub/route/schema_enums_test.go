package route

import (
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"sort"
	"strconv"
	"testing"

	C "github.com/metacubex/mihomo/constant"
)

// The hardcoded enum slices in schemaEnums must keep up with upstream's
// String() methods; a value added there without a schema entry fails here.
// The FindProcessMode enum is not covered: its "strict" value comes from a
// default branch, which a switch-literal check cannot see.
func TestSchemaEnumsMatchUpstream(t *testing.T) {
	enums := schemaEnums()
	cases := []struct {
		name     string
		tag      reflect.Type
		typeName string
		file     string
	}{
		{"type", reflect.TypeOf(C.HTTP), "Type", "../../constant/metadata.go"},
		{"network", reflect.TypeOf(C.TCP), "NetWork", "../../constant/metadata.go"},
		{"dns prefer", reflect.TypeOf(C.DualStack), "DNSPrefer", "../../constant/dns.go"},
	}
	for _, testCase := range cases {
		literals := stringMethodLiterals(t, testCase.file, testCase.typeName)
		if !sameStringSet(enums[testCase.tag], literals) {
			t.Errorf("%s enum = %v, upstream accepts %v", testCase.name, enums[testCase.tag], literals)
		}
	}
}

// stringMethodLiterals collects the strings the type's String method returns
// from explicit cases, skipping the fallback default.
func stringMethodLiterals(t *testing.T, fileName, typeName string) []string {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, fileName, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var literals []string
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "String" || fn.Recv == nil || len(fn.Recv.List) != 1 {
			continue
		}
		receiver := ""
		switch recv := fn.Recv.List[0].Type.(type) {
		case *ast.Ident:
			receiver = recv.Name
		case *ast.StarExpr:
			if ident, ok := recv.X.(*ast.Ident); ok {
				receiver = ident.Name
			}
		}
		if receiver != typeName {
			continue
		}
		var typeSwitch *ast.SwitchStmt
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			if switchStmt, ok := node.(*ast.SwitchStmt); ok && typeSwitch == nil {
				typeSwitch = switchStmt
				return false
			}
			return true
		})
		if typeSwitch == nil {
			t.Fatalf("%s.String has no switch in %s", typeName, fileName)
		}
		for _, stmt := range typeSwitch.Body.List {
			clause, ok := stmt.(*ast.CaseClause)
			if !ok || len(clause.List) == 0 {
				continue
			}
			for _, inner := range clause.Body {
				ret, ok := inner.(*ast.ReturnStmt)
				if !ok || len(ret.Results) != 1 {
					continue
				}
				lit, ok := ret.Results[0].(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					continue
				}
				name, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Fatal(err)
				}
				literals = append(literals, name)
			}
		}
	}
	if len(literals) == 0 {
		t.Fatalf("no String cases for %s in %s", typeName, fileName)
	}
	sort.Strings(literals)
	return literals
}

func sameStringSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	left := append([]string(nil), a...)
	right := append([]string(nil), b...)
	sort.Strings(left)
	sort.Strings(right)
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}
