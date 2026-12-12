package rules

import (
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// SUB-RULE's payload is the parenthesised rule; the sub-rules entry is the
// target, so the hint must not describe the target as the payload.
func TestSubRulePayloadDescribesPayload(t *testing.T) {
	for _, rule := range RuleTypes() {
		if rule.Name != "SUB-RULE" {
			continue
		}
		if !strings.Contains(rule.Payload, "parenthesised rule") {
			t.Fatalf("SUB-RULE payload = %q, want the parenthesised rule it parses", rule.Payload)
		}
		return
	}
	t.Fatal("SUB-RULE missing from the rule type table")
}

func TestRuleTypesMatchParser(t *testing.T) {
	want, wantParams := parseRuleCases(t)
	got := make(map[string]bool, len(RuleTypes()))
	params := make(map[string][]string, len(RuleTypes()))
	for _, rule := range RuleTypes() {
		if got[rule.Name] {
			t.Fatalf("duplicate rule type %q", rule.Name)
		}
		got[rule.Name] = true
		params[rule.Name] = rule.Params
	}
	if len(got) != len(want) {
		t.Fatalf("rule type table differs from ParseRule\n got: %v\nwant: %v", sortedRuleKeys(got), sortedRuleKeys(want))
	}
	for name := range want {
		if !got[name] {
			t.Errorf("ParseRule handles %q but the rule type table does not", name)
		}
	}
	for name := range got {
		if !want[name] {
			t.Errorf("rule type table lists %q but ParseRule does not handle it", name)
		}
	}
	// Rules whose parser case reads the params list must document it; the
	// others must not offer a param that is silently ignored.
	for name := range want {
		if !slicesEqual(params[name], wantParams[name]) {
			t.Errorf("%s params = %v, want %v", name, params[name], wantParams[name])
		}
	}
}

func parseRuleCases(t *testing.T) (map[string]bool, map[string][]string) {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "parser.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var fn *ast.FuncDecl
	for _, decl := range file.Decls {
		if f, ok := decl.(*ast.FuncDecl); ok && f.Name.Name == "ParseRule" {
			fn = f
			break
		}
	}
	if fn == nil {
		t.Fatal("ParseRule not found in parser.go")
	}

	var typeSwitch *ast.SwitchStmt
	ast.Inspect(fn.Body, func(node ast.Node) bool {
		switchStmt, ok := node.(*ast.SwitchStmt)
		if !ok {
			return true
		}
		ident, ok := switchStmt.Tag.(*ast.Ident)
		if !ok || ident.Name != "tp" {
			return true
		}
		typeSwitch = switchStmt
		return false
	})
	if typeSwitch == nil {
		t.Fatal("no switch on tp in ParseRule")
	}

	result := make(map[string]bool)
	params := make(map[string][]string)
	for _, stmt := range typeSwitch.Body.List {
		clause, ok := stmt.(*ast.CaseClause)
		if !ok {
			continue
		}
		acceptsParams := clauseAcceptsParams(clause)
		for _, expr := range clause.List {
			lit, ok := expr.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				t.Fatalf("case expression %v is not a string literal", expr)
			}
			name, err := strconv.Unquote(lit.Value)
			if err != nil {
				t.Fatal(err)
			}
			result[name] = true
			if acceptsParams {
				params[name] = []string{"no-resolve", "src"}
			}
		}
	}
	return result, params
}

// clauseAcceptsParams reports whether the case reads the params list through
// RC.ParseParams.
func clauseAcceptsParams(clause *ast.CaseClause) bool {
	for _, stmt := range clause.Body {
		var found bool
		ast.Inspect(stmt, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok || found {
				return true
			}
			selector, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || selector.Sel.Name != "ParseParams" {
				return true
			}
			if ident, ok := selector.X.(*ast.Ident); ok && ident.Name == "RC" {
				found = true
			}
			return true
		})
		if found {
			return true
		}
	}
	return false
}

func slicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func sortedRuleKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
