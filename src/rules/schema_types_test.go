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

func TestRuleTypesMatchParser(t *testing.T) {
	want := parseRuleCases(t)
	got := make(map[string]bool, len(RuleTypes()))
	for _, rule := range RuleTypes() {
		if got[rule.Name] {
			t.Fatalf("duplicate rule type %q", rule.Name)
		}
		got[rule.Name] = true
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
}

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

func parseRuleCases(t *testing.T) map[string]bool {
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

	result := make(map[string]bool)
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
			for _, expr := range clause.List {
				lit, ok := expr.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					continue
				}
				name, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Fatal(err)
				}
				result[name] = true
			}
		}
		return false
	})
	return result
}

func sortedRuleKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
