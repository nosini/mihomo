package configschema

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"testing"
	"time"
)

type testEnum int

const (
	testFirst testEnum = iota
	testSecond
)

func (e testEnum) String() string {
	if e == testSecond {
		return "second"
	}
	return "first"
}

type testText string

func (t *testText) UnmarshalText(data []byte) error {
	*t = testText(data)
	return nil
}

type testCased int

func (c testCased) MarshalText() ([]byte, error) {
	return []byte("Mips"), nil
}

type embeddedOptions struct {
	Embedded string `test:"embedded"`
}

type sampleOptions struct {
	embeddedOptions `test:",squash"`
	Name            string            `test:"name"`
	Optional        string            `test:"optional,omitempty"`
	Count           uint              `test:"count"`
	Enabled         bool              `test:"enabled"`
	Ratio           float64           `test:"ratio"`
	Bytes           []byte            `test:"bytes,omitempty"`
	Values          []string          `test:"values,omitempty"`
	Mapping         map[string]string `test:"mapping,omitempty"`
	Anything        any               `test:"anything,omitempty"`
	Mode            testEnum          `test:"mode,omitempty"`
	Text            testText          `test:"text,omitempty"`
	Prefix          netip.Prefix      `test:"prefix,omitempty"`
	Address         netip.Addr        `test:"address,omitempty"`
	Endpoint        netip.AddrPort    `test:"endpoint,omitempty"`
	Duration        time.Duration     `test:"duration,omitempty"`
	Ignored         string            `test:"-"`
	unexported      string
}

func TestSchemaMapping(t *testing.T) {
	reflector := &Reflector{Enums: map[reflect.Type][]string{
		reflect.TypeOf(testEnum(0)): {"second", "first"},
	}}
	node, err := reflector.Schema(sampleOptions{Enabled: true, Mode: testSecond}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if node.Type != "object" {
		t.Fatalf("root type = %q", node.Type)
	}
	keys := node.Properties.Keys()
	wantKeys := []string{
		"embedded", "name", "optional", "count", "enabled", "ratio", "bytes",
		"values", "mapping", "anything", "mode", "text", "prefix", "address",
		"endpoint", "duration",
	}
	if !reflect.DeepEqual(keys, wantKeys) {
		t.Fatalf("property order = %v, want %v", keys, wantKeys)
	}
	wantRequired := []string{"embedded", "name", "count", "enabled", "ratio"}
	if !reflect.DeepEqual(node.Required, wantRequired) {
		t.Fatalf("required = %v, want %v", node.Required, wantRequired)
	}

	expectType := func(key, typ string) *Node {
		t.Helper()
		child, ok := node.Properties.Get(key)
		if !ok {
			t.Fatalf("missing property %q", key)
		}
		if child.Type != typ {
			t.Fatalf("%s type = %q, want %q", key, child.Type, typ)
		}
		return child
	}
	expectType("enabled", "boolean")
	expectType("count", "integer")
	expectType("ratio", "number")
	expectType("bytes", "string")
	expectType("anything", "")
	if minimum := expectType("count", "integer").Minimum; minimum == nil || *minimum != 0 {
		t.Fatalf("unsigned minimum = %v", minimum)
	}
	if values := expectType("mode", "string").Enum; !reflect.DeepEqual(values, []string{"first", "second"}) {
		t.Fatalf("enum = %v", values)
	}
	expectType("text", "string")
	if format := expectType("prefix", "string").Format; format != "cidr" {
		t.Fatalf("prefix format = %q", format)
	}
	if format := expectType("address", "string").Format; format != "ip" {
		t.Fatalf("address format = %q", format)
	}
	if format := expectType("endpoint", "string").Format; format != "ip-port" {
		t.Fatalf("endpoint format = %q", format)
	}
	expectType("duration", "integer")
	if child, _ := node.Properties.Get("enabled"); child.Default != true {
		t.Fatalf("enabled default = %v", child.Default)
	}
	if _, ok := node.Properties.Get("Ignored"); ok {
		t.Fatal("skipped field was included")
	}
}

// A default whose text form spells a value differently from the enum still
// reports the enum's own entry.
func TestEnumDefaultMatchesCaseInsensitively(t *testing.T) {
	reflector := &Reflector{Enums: map[reflect.Type][]string{
		reflect.TypeOf(testCased(0)): {"gvisor", "mips"},
	}}
	node, err := reflector.Schema(struct {
		Stack testCased `test:"stack"`
	}{}, "test")
	if err != nil {
		t.Fatal(err)
	}
	stack, ok := node.Properties.Get("stack")
	if !ok {
		t.Fatal("missing stack")
	}
	if !reflect.DeepEqual(stack.Enum, []string{"gvisor", "mips"}) {
		t.Fatalf("enum = %v", stack.Enum)
	}
	if stack.Default != "mips" {
		t.Fatalf("stack default = %v, want the enum entry %q", stack.Default, "mips")
	}
}

func TestSchemaYAMLHasNoRequired(t *testing.T) {
	reflector := &Reflector{}
	node, err := reflector.Schema(struct {
		Name string `yaml:"name"`
	}{}, "yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(node.Required) != 0 {
		t.Fatalf("yaml required = %v", node.Required)
	}
}

func TestSchemaRecursion(t *testing.T) {
	type recursive struct {
		Name string     `test:"name"`
		Next *recursive `test:"next,omitempty"`
	}
	reflector := &Reflector{}
	node, err := reflector.Schema(recursive{}, "test")
	if err != nil {
		t.Fatal(err)
	}
	next, ok := node.Properties.Get("next")
	if !ok {
		t.Fatal("missing next")
	}
	if next.GoType != "configschema.recursive" {
		t.Fatalf("recursive fallback = %+v", next)
	}
	if next.Properties != nil {
		t.Fatal("recursive type was expanded")
	}
}

func TestOrderedMapMarshalKeepsOrder(t *testing.T) {
	values := NewOrderedMap()
	values.Set("z", &Node{Type: "string"})
	values.Set("a", &Node{Type: "integer"})
	data, err := json.Marshal(values)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != `{"z":{"type":"string"},"a":{"type":"integer"}}` {
		t.Fatalf("marshal = %s", data)
	}
}

func TestTitle(t *testing.T) {
	cases := map[string]string{
		"mixed-port":      "Mixed port",
		"dns":             "DNS",
		"ipv6":            "IPv6",
		"sourceIP":        "Source IP",
		"ipv6-timeout":    "IPv6 timeout",
		"flatpakApp":      "Flatpak app",
		"outboundDns":     "Outbound DNS",
		"external-ui-url": "External UI URL",
	}
	for input, want := range cases {
		if got := Title(input); got != want {
			t.Errorf("Title(%q) = %q, want %q", input, got, want)
		}
	}
}
