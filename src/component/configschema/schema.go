// Package configschema builds JSON Schema descriptions of Go option structs by
// reflection. It has no knowledge of mihomo, so the same reflector can describe
// configuration, outbound, inbound and rule option types.
package configschema

import (
	"bytes"
	"encoding"
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
	"sort"
	"strings"
	"time"
)

// RuleType describes one value accepted by a rule's type field.
type RuleType struct {
	Name    string   `json:"name"`
	Payload string   `json:"payload,omitempty"`
	Params  []string `json:"params,omitempty"`
}

// Node is a JSON Schema draft 2020-12 fragment. Only fields used by the
// generated document are represented.
type Node struct {
	Type                 string      `json:"type,omitempty"`
	Schema               string      `json:"$schema,omitempty"`
	Title                string      `json:"title,omitempty"`
	Description          string      `json:"description,omitempty"`
	Properties           *OrderedMap `json:"properties,omitempty"`
	Required             []string    `json:"required,omitempty"`
	Items                *Node       `json:"items,omitempty"`
	AdditionalProperties *Node       `json:"additionalProperties,omitempty"`
	Enum                 []string    `json:"enum,omitempty"`
	Const                any         `json:"const,omitempty"`
	Default              any         `json:"default,omitempty"`
	Format               string      `json:"format,omitempty"`
	OneOf                []*Node     `json:"oneOf,omitempty"`
	AnyOf                []*Node     `json:"anyOf,omitempty"`
	Ref                  string      `json:"$ref,omitempty"`
	Defs                 *OrderedMap `json:"$defs,omitempty"`
	GoType               string      `json:"x-go-type,omitempty"`
	Discriminator        string      `json:"x-discriminator,omitempty"`
	Section              string      `json:"x-section,omitempty"`
	Runtime              bool        `json:"x-runtime,omitempty"`
	RuleTypes            []RuleType  `json:"x-rule-types,omitempty"`
	Minimum              *float64    `json:"minimum,omitempty"`
	Maximum              *float64    `json:"maximum,omitempty"`
}

var (
	// Shared bounds so generated nodes can point at one value.
	minimumZero = 0.0
	maximumByte = 255.0
)

// OrderedMap is a string-keyed map that marshals in insertion order, so
// generated properties keep the order of the Go fields they came from.
type OrderedMap struct {
	keys   []string
	values map[string]*Node
}

// NewOrderedMap returns an empty ordered map.
func NewOrderedMap() *OrderedMap {
	return &OrderedMap{values: make(map[string]*Node)}
}

// Set adds or replaces a value. A replaced key keeps its original position.
func (m *OrderedMap) Set(key string, value *Node) {
	if m.values == nil {
		m.values = make(map[string]*Node)
	}
	if _, exists := m.values[key]; !exists {
		m.keys = append(m.keys, key)
	}
	m.values[key] = value
}

// Get returns the value for key.
func (m *OrderedMap) Get(key string) (*Node, bool) {
	if m == nil {
		return nil, false
	}
	value, ok := m.values[key]
	return value, ok
}

// Keys returns the keys in insertion order.
func (m *OrderedMap) Keys() []string {
	if m == nil {
		return nil
	}
	return append([]string(nil), m.keys...)
}

// Len returns the number of entries.
func (m *OrderedMap) Len() int {
	if m == nil {
		return 0
	}
	return len(m.keys)
}

// MarshalJSON implements json.Marshaler.
func (m *OrderedMap) MarshalJSON() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteByte('{')
	if m != nil {
		for i, key := range m.keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			encodedKey, err := json.Marshal(key)
			if err != nil {
				return nil, err
			}
			buf.Write(encodedKey)
			buf.WriteByte(':')
			encodedValue, err := json.Marshal(m.values[key])
			if err != nil {
				return nil, err
			}
			buf.Write(encodedValue)
		}
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

// Reflector turns Go types into JSON Schema fragments.
type Reflector struct {
	// Enums maps named types to their accepted string values.
	Enums map[reflect.Type][]string
}

// Schema describes the type of value. tag is the struct tag whose keys and
// options the relevant decoder uses, for example "yaml" or "proxy".
func (r *Reflector) Schema(value any, tag string) (*Node, error) {
	if value == nil {
		return &Node{}, nil
	}
	return r.schemaType(reflect.TypeOf(value), reflect.ValueOf(value), tag, make(map[reflect.Type]bool))
}

func (r *Reflector) enumValues(t reflect.Type) []string {
	if r == nil || r.Enums == nil {
		return nil
	}
	values := r.Enums[t]
	if len(values) == 0 {
		return nil
	}
	result := append([]string(nil), values...)
	sort.Strings(result)
	return result
}

func (r *Reflector) schemaType(t reflect.Type, v reflect.Value, tag string, stack map[reflect.Type]bool) (*Node, error) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
		if v.IsValid() {
			if v.IsNil() {
				v = reflect.Value{}
			} else {
				v = v.Elem()
			}
		}
	}

	if t == reflect.TypeOf(netip.Prefix{}) {
		return &Node{Type: "string", Format: "cidr"}, nil
	}
	if t == reflect.TypeOf(netip.Addr{}) {
		return &Node{Type: "string", Format: "ip"}, nil
	}
	if t == reflect.TypeOf(netip.AddrPort{}) {
		return &Node{Type: "string", Format: "ip-port"}, nil
	}
	if t == reflect.TypeOf(time.Duration(0)) {
		if tag == "yaml" {
			// yaml.v3 parses durations from duration strings.
			return &Node{Type: "string"}, nil
		}
		// The structure decoder reads durations as plain integers.
		return &Node{Type: "integer"}, nil
	}
	if values := r.enumValues(t); len(values) > 0 {
		return &Node{Type: "string", Enum: values}, nil
	}
	if implementsTextUnmarshaler(t) {
		return &Node{Type: "string"}, nil
	}
	if implementsUnmarshalYAML(t) {
		return fallback(t), nil
	}
	if stack[t] {
		return fallback(t), nil
	}

	switch t.Kind() {
	case reflect.Bool:
		return &Node{Type: "boolean"}, nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return &Node{Type: "integer"}, nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		zero := 0.0
		return &Node{Type: "integer", Minimum: &zero}, nil
	case reflect.Float32, reflect.Float64:
		return &Node{Type: "number"}, nil
	case reflect.String:
		return &Node{Type: "string"}, nil
	case reflect.Slice, reflect.Array:
		if t.Elem().Kind() == reflect.Uint8 {
			return byteSchema(t.Kind(), tag), nil
		}
		item, err := r.elemSchema(t, t.Elem(), tag, stack)
		if err != nil {
			return nil, err
		}
		return &Node{Type: "array", Items: item}, nil
	case reflect.Map:
		value, err := r.elemSchema(t, t.Elem(), tag, stack)
		if err != nil {
			return nil, err
		}
		return &Node{Type: "object", AdditionalProperties: value}, nil
	case reflect.Interface:
		return &Node{}, nil
	case reflect.Struct:
		stack[t] = true
		node, err := r.structSchema(t, v, tag, stack)
		delete(stack, t)
		return node, err
	case reflect.Chan, reflect.Func, reflect.UnsafePointer:
		return nil, fmt.Errorf("configschema: unsupported type %s", t)
	default:
		return nil, fmt.Errorf("configschema: unsupported kind %s for %s", t.Kind(), t)
	}
}

func (r *Reflector) structSchema(t reflect.Type, v reflect.Value, tag string, stack map[reflect.Type]bool) (*Node, error) {
	node := &Node{Type: "object"}
	properties := NewOrderedMap()
	var required []string

	for i := 0; i < t.NumField(); i++ {
		field := t.Field(i)
		fieldValue := reflect.Value{}
		if v.IsValid() && v.Kind() == reflect.Struct {
			fieldValue = v.Field(i)
		}
		if err := r.addField(node, properties, &required, field, fieldValue, tag, stack); err != nil {
			return nil, err
		}
	}

	if properties.Len() > 0 {
		node.Properties = properties
	}
	if len(required) > 0 {
		node.Required = required
	}
	return node, nil
}

func (r *Reflector) addField(node *Node, properties *OrderedMap, required *[]string, field reflect.StructField, fieldValue reflect.Value, tag string, stack map[reflect.Type]bool) error {
	if field.PkgPath != "" && !field.Anonymous {
		return nil
	}
	name, omitempty, squash, asString, skip := parseTag(field, tag)
	if skip {
		return nil
	}

	fieldType := field.Type
	for fieldType.Kind() == reflect.Pointer {
		fieldType = fieldType.Elem()
	}
	if field.Anonymous && fieldType.Kind() == reflect.Struct && tag != "yaml" && !isScalarStruct(fieldType) {
		// The structure decoder and encoding/json flatten anonymous struct
		// fields into their properties; yaml.v3 needs an explicit ,inline.
		squash = true
	}
	if squash && fieldType.Kind() == reflect.Struct {
		if stack[fieldType] {
			return nil
		}
		embeddedValue := fieldValue
		for embeddedValue.IsValid() && embeddedValue.Kind() == reflect.Pointer {
			if embeddedValue.IsNil() {
				embeddedValue = reflect.Value{}
				break
			}
			embeddedValue = embeddedValue.Elem()
		}
		stack[fieldType] = true
		embedded, err := r.structSchema(fieldType, embeddedValue, tag, stack)
		delete(stack, fieldType)
		if err != nil {
			return err
		}
		if embedded.Properties != nil {
			for _, key := range embedded.Properties.Keys() {
				value, _ := embedded.Properties.Get(key)
				properties.Set(key, value)
			}
		}
		for _, key := range embedded.Required {
			if !contains(*required, key) {
				*required = append(*required, key)
			}
		}
		return nil
	}

	child, err := r.schemaType(field.Type, fieldValue, tag, stack)
	if err != nil {
		return err
	}
	// encoding/json honours ",string" only on string, number and boolean
	// fields, where it exchanges the JSON encoding of the value as a string.
	asString = asString && isJSONStringable(fieldType.Kind())
	if asString {
		child.Type = "string"
		child.Minimum = nil
		child.Maximum = nil
	}
	if child.Title == "" {
		child.Title = Title(name)
	}
	setDefault(child, field.Type, fieldValue)
	if asString && child.Default != nil && len(child.Enum) == 0 {
		encoded, err := json.Marshal(child.Default)
		if err != nil {
			return fmt.Errorf("%s default: %w", name, err)
		}
		child.Default = string(encoded)
	}
	properties.Set(name, child)
	// Only the structure decoder rejects a missing non-omitempty field;
	// yaml.v3 and encoding/json fill in the zero value.
	if tag != "yaml" && tag != "json" && !omitempty && !contains(*required, name) {
		*required = append(*required, name)
	}
	return nil
}

// parseTag reads one field's name and options as the decoder for tag
// understands them. "yaml" and "json" have their own rules; every other tag
// follows common/structure's decoder, which squashes anonymous structs,
// recognises only the ,squash option, requires non-omitempty fields and
// matches keys case-insensitively, so untagged fields are named like yaml's
// lowercase convention.
func parseTag(field reflect.StructField, tag string) (name string, omitempty, squash, asString, skip bool) {
	raw := field.Tag.Get(tag)
	if raw == "-" {
		return "", false, false, false, true
	}
	name = field.Name
	untagged := func() {
		// yaml.v3 keys untagged fields by their lowercased name; the
		// structure decoder matches the Go name case-insensitively, so the
		// lowercase form describes both. encoding/json keeps the Go name.
		if tag != "json" {
			name = strings.ToLower(name)
		}
	}
	if raw != "" {
		parts := strings.Split(raw, ",")
		if parts[0] == "-" {
			return "", false, false, false, true
		}
		if parts[0] != "" {
			name = parts[0]
		} else {
			untagged()
		}
		for _, option := range parts[1:] {
			switch option {
			case "omitempty":
				omitempty = true
			case "squash":
				if tag != "yaml" && tag != "json" {
					squash = true
				}
			case "inline":
				if tag == "yaml" {
					squash = true
				}
			case "string":
				if tag == "json" {
					asString = true
				}
			}
		}
	} else {
		untagged()
	}
	return name, omitempty, squash, asString, false
}

func isJSONStringable(kind reflect.Kind) bool {
	switch kind {
	case reflect.String, reflect.Bool,
		reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64:
		return true
	}
	return false
}

func contains(values []string, value string) bool {
	for _, existing := range values {
		if existing == value {
			return true
		}
	}
	return false
}

// byteSchema describes a byte slice or array as the decoder for tag accepts
// it. common/structure takes a base64 string or an integer sequence, yaml.v3
// decodes a plain integer sequence, encoding/json exchanges base64 strings,
// and fixed-size arrays are integer sequences under every decoder.
func byteSchema(kind reflect.Kind, tag string) *Node {
	byteItem := &Node{Type: "integer", Minimum: &minimumZero, Maximum: &maximumByte}
	if kind == reflect.Array || tag == "yaml" {
		return &Node{Type: "array", Items: byteItem}
	}
	if tag == "json" {
		return &Node{Type: "string"}
	}
	return &Node{AnyOf: []*Node{
		{Type: "string"},
		{Type: "array", Items: byteItem},
	}}
}

// elemSchema describes a container's element while tracking the named
// container type against recursion, so a self-referential definition falls
// back to x-go-type instead of overflowing the stack.
func (r *Reflector) elemSchema(container, elem reflect.Type, tag string, stack map[reflect.Type]bool) (*Node, error) {
	if container.Name() == "" {
		return r.schemaType(elem, reflect.Value{}, tag, stack)
	}
	if stack[container] {
		return fallback(container), nil
	}
	stack[container] = true
	defer delete(stack, container)
	return r.schemaType(elem, reflect.Value{}, tag, stack)
}

func fallback(t reflect.Type) *Node {
	return &Node{GoType: t.String()}
}

// ScalarStruct reports whether t is a struct the reflector describes as one
// scalar value rather than an object.
func ScalarStruct(t reflect.Type) bool {
	return isScalarStruct(t)
}

func implementsTextUnmarshaler(t reflect.Type) bool {
	var unmarshaler encoding.TextUnmarshaler
	unmarshalerType := reflect.TypeOf(&unmarshaler).Elem()
	if t.Implements(unmarshalerType) {
		return true
	}
	if t.Kind() != reflect.Pointer && reflect.PointerTo(t).Implements(unmarshalerType) {
		return true
	}
	return false
}

func implementsUnmarshalYAML(t reflect.Type) bool {
	if _, ok := t.MethodByName("UnmarshalYAML"); ok {
		return true
	}
	if t.Kind() != reflect.Pointer {
		if _, ok := reflect.PointerTo(t).MethodByName("UnmarshalYAML"); ok {
			return true
		}
	}
	return false
}

func setDefault(node *Node, t reflect.Type, v reflect.Value) {
	for t.Kind() == reflect.Pointer {
		if !v.IsValid() || v.IsNil() {
			return
		}
		t = t.Elem()
		v = v.Elem()
	}
	if !v.IsValid() {
		return
	}
	if len(node.Enum) > 0 {
		// An enum's zero value is usually a real choice (find-process-mode's
		// "strict", ip-version's "dual"), so report it when it is one of the
		// accepted values. Some types spell a value differently from its text
		// form (tun stacks), so match case-insensitively and emit the enum's
		// own entry.
		if text, ok := enumText(v); ok {
			if index := enumEntryIndex(node.Enum, text); index >= 0 {
				node.Default = node.Enum[index]
			}
		}
		return
	}
	if !isNonZero(v) {
		return
	}
	if t.Kind() == reflect.Struct && !isScalarStruct(t) {
		// Nested objects carry defaults on their own properties.
		return
	}
	node.Default = v.Interface()
}

func enumText(v reflect.Value) (string, bool) {
	if !v.CanInterface() {
		return "", false
	}
	value := v.Interface()
	if marshaler, ok := value.(encoding.TextMarshaler); ok {
		text, err := marshaler.MarshalText()
		return string(text), err == nil
	}
	if stringer, ok := value.(fmt.Stringer); ok {
		// Integer enums usually implement only String.
		return stringer.String(), true
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", false
	}
	var text string
	if err := json.Unmarshal(encoded, &text); err != nil {
		return "", false
	}
	return text, true
}

// enumEntryIndex finds the enum entry equal to text, or the one that differs
// only in case, so a default always uses one of the declared values.
func enumEntryIndex(values []string, text string) int {
	for index, value := range values {
		if value == text {
			return index
		}
	}
	for index, value := range values {
		if strings.EqualFold(value, text) {
			return index
		}
	}
	return -1
}

func isScalarStruct(t reflect.Type) bool {
	if t == reflect.TypeOf(netip.Prefix{}) || t == reflect.TypeOf(netip.Addr{}) ||
		t == reflect.TypeOf(netip.AddrPort{}) || t == reflect.TypeOf(time.Duration(0)) {
		return true
	}
	return implementsTextUnmarshaler(t) || implementsUnmarshalYAML(t)
}

func isNonZero(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Slice, reflect.Map, reflect.String:
		return v.Len() > 0
	case reflect.Bool:
		return v.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return v.Int() != 0
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return v.Uint() != 0
	case reflect.Float32, reflect.Float64:
		return v.Float() != 0
	case reflect.Interface, reflect.Pointer:
		return !v.IsNil()
	default:
		return !v.IsZero()
	}
}
