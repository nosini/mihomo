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
	// Under a structure-style tag a byte slice is a base64 string or an
	// integer sequence, whichever the mapping carries.
	if bytes, _ := node.Properties.Get("bytes"); len(bytes.AnyOf) != 2 ||
		bytes.AnyOf[0].Type != "string" ||
		bytes.AnyOf[1].Type != "array" {
		t.Fatalf("bytes = %+v", bytes)
	} else if item := bytes.AnyOf[1].Items; item.Type != "integer" ||
		item.Minimum == nil || *item.Minimum != 0 ||
		item.Maximum == nil || *item.Maximum != 255 {
		t.Fatalf("bytes items = %+v", item)
	}
	expectType("anything", "")
	if minimum := expectType("count", "integer").Minimum; minimum == nil || *minimum != 0 {
		t.Fatalf("unsigned minimum = %v", minimum)
	}
	if values := expectType("mode", "string").Enum; !reflect.DeepEqual(values, []string{"first", "second"}) {
		t.Fatalf("enum = %v", values)
	}
	if child, _ := node.Properties.Get("mode"); child.Default != "second" {
		t.Fatalf("mode default = %v, want second", child.Default)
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

// encoding/json neither requires fields nor renames untagged ones, and it
// exchanges byte slices as base64 strings.
func TestSchemaJSON(t *testing.T) {
	reflector := &Reflector{}
	node, err := reflector.Schema(struct {
		Bytes    []byte `json:"bytes"`
		Count    int    `json:"count,string"`
		Flag     bool   `json:"flag,string"`
		Port     int    `json:"port,omitempty"`
		Untagged string
	}{}, "json")
	if err != nil {
		t.Fatal(err)
	}
	if len(node.Required) != 0 {
		t.Fatalf("json required = %v", node.Required)
	}
	if bytes := mustProperty(t, node, "bytes"); bytes.Type != "string" {
		t.Fatalf("json bytes type = %q", bytes.Type)
	}
	if count := mustProperty(t, node, "count"); count.Type != "string" {
		t.Fatalf("json \",string\" integer type = %q", count.Type)
	}
	if flag := mustProperty(t, node, "flag"); flag.Type != "string" {
		t.Fatalf("json \",string\" boolean type = %q", flag.Type)
	}
	keys := node.Properties.Keys()
	if !reflect.DeepEqual(keys, []string{"bytes", "count", "flag", "port", "Untagged"}) {
		t.Fatalf("json property names = %v", keys)
	}

	// A ",string" default is the string encoding/json exchanges, and the
	// option is ignored on kinds encoding/json does not quote.
	count := 7
	node, err = reflector.Schema(struct {
		Count *int     `json:"count,string"`
		Flag  bool     `json:"flag,string"`
		Name  string   `json:"name,string"`
		List  []string `json:"list,string"`
	}{Count: &count, Flag: true, Name: "a"}, "json")
	if err != nil {
		t.Fatal(err)
	}
	if count := mustProperty(t, node, "count"); count.Default != "7" {
		t.Fatalf("json \",string\" integer default = %#v", count.Default)
	}
	if flag := mustProperty(t, node, "flag"); flag.Default != "true" {
		t.Fatalf("json \",string\" boolean default = %#v", flag.Default)
	}
	if name := mustProperty(t, node, "name"); name.Default != `"a"` {
		t.Fatalf("json \",string\" string default = %#v", name.Default)
	}
	if list := mustProperty(t, node, "list"); list.Type != "array" {
		t.Fatalf("json \",string\" on a slice changed its type to %q", list.Type)
	}
}

// yaml.v3 decodes byte slices as integer sequences and durations as duration
// strings.
func TestSchemaYAML(t *testing.T) {
	reflector := &Reflector{}
	node, err := reflector.Schema(struct {
		Bytes    []byte        `yaml:"bytes"`
		Fixed    [4]byte       `yaml:"fixed"`
		Duration time.Duration `yaml:"duration"`
	}{}, "yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"bytes", "fixed"} {
		child := mustProperty(t, node, key)
		if child.Type != "array" || child.Items == nil || child.Items.Type != "integer" ||
			child.Items.Minimum == nil || child.Items.Maximum == nil {
			t.Fatalf("yaml %s = %+v", key, child)
		}
	}
	if duration := mustProperty(t, node, "duration"); duration.Type != "string" {
		t.Fatalf("yaml duration type = %q", duration.Type)
	}
}

// yaml.v3 only flattens an embedded struct marked ,inline; the structure
// decoder only knows ,squash and flattens anonymous fields by itself.
func TestSchemaEmbedded(t *testing.T) {
	type inner struct {
		Value string `val:"value"`
	}
	reflector := &Reflector{}
	implicit, err := reflector.Schema(struct {
		inner `yaml:"inner"`
	}{}, "yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := implicit.Properties.Get("value"); ok {
		t.Fatal("yaml flattened an embedded struct without ,inline")
	}
	if _, ok := mustProperty(t, implicit, "inner").Properties.Get("value"); !ok {
		t.Fatal("yaml embedded struct is not a nested property")
	}
	inlined, err := reflector.Schema(struct {
		inner `yaml:",inline"`
	}{}, "yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := inlined.Properties.Get("value"); !ok {
		t.Fatal("yaml did not flatten an ,inline embedded struct")
	}
	squashed, err := reflector.Schema(struct {
		Inner inner `val:"inner,squash"`
	}{}, "val")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := squashed.Properties.Get("value"); !ok {
		t.Fatal("structure decoder did not squash a ,squash field")
	}
	ignored, err := reflector.Schema(struct {
		Inner inner `val:"inner,inline"`
	}{}, "val")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ignored.Properties.Get("value"); ok {
		t.Fatal("structure decoder squashed a field marked ,inline")
	}
}

// Named slice and map types recurse safely instead of overflowing.
func TestSchemaRecursiveContainers(t *testing.T) {
	type tree []tree
	type forest map[string]forest
	reflector := &Reflector{}
	node, err := reflector.Schema(struct {
		Tree   tree   `test:"tree"`
		Forest forest `test:"forest"`
	}{}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if tree := mustProperty(t, node, "tree"); tree.Items == nil || tree.Items.GoType != "configschema.tree" {
		t.Fatalf("recursive slice = %+v", tree)
	}
	if forest := mustProperty(t, node, "forest"); forest.AdditionalProperties == nil ||
		forest.AdditionalProperties.GoType != "configschema.forest" {
		t.Fatalf("recursive map = %+v", forest)
	}
}

func mustProperty(t *testing.T, node *Node, key string) *Node {
	t.Helper()
	child, ok := node.Properties.Get(key)
	if !ok {
		t.Fatalf("missing property %q", key)
	}
	return child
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
		"ipv4":            "IPv4",
		"ipv6":            "IPv6",
		"sourceIP":        "Source IP",
		"ipv6-timeout":    "IPv6 timeout",
		"flatpakApp":      "Flatpak app",
		"outboundDns":     "Outbound DNS",
		"external-ui-url": "External UI URL",
		"uuid":            "UUID",
		"alterId":         "Alter ID",
		"alpn":            "ALPN",
		"quic":            "QUIC",
		"http":            "HTTP",
		"https":           "HTTPS",
		"bpf":             "BPF",
		"dscp":            "DSCP",
		"ttl":             "TTL",
		"lan":             "LAN",
		"nat":             "NAT",
		"id":              "ID",
		"ünicode":         "Ünicode",
	}
	for input, want := range cases {
		if got := Title(input); got != want {
			t.Errorf("Title(%q) = %q, want %q", input, got, want)
		}
	}
}
