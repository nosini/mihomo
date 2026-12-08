package route

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"sync"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/adapter/provider"
	"github.com/metacubex/mihomo/component/configschema"
	"github.com/metacubex/mihomo/component/process"
	cfg "github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/rules"
	ruleprovider "github.com/metacubex/mihomo/rules/provider"
	"github.com/metacubex/mihomo/tunnel"

	"github.com/metacubex/chi"
	"github.com/metacubex/http"
)

const schemaVersion = 1

type schemaDocument struct {
	Version     int                `json:"version"`
	Mihomo      string             `json:"mihomo"`
	Config      *configschema.Node `json:"config"`
	Connections schemaConnections  `json:"connections"`
	Endpoints   []schemaEndpoint   `json:"endpoints"`
	Navigation  []schemaNavItem    `json:"navigation"`
}

type schemaConnections struct {
	Columns []schemaColumn `json:"columns"`
}

type schemaColumn struct {
	Key         string `json:"key"`
	Title       string `json:"title"`
	Description string `json:"description,omitempty"`
	Type        string `json:"type"`
	Format      string `json:"format,omitempty"`
}

type schemaEndpoint struct {
	Method      string `json:"method"`
	Path        string `json:"path"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Kind        string `json:"kind"`
	Confirm     bool   `json:"confirm,omitempty"`
}

type schemaResponse struct {
	json []byte
	gzip []byte
	hash string
}

var schemaCache = sync.OnceValues(buildSchemaResponse)

// schemaDefaultConfig is captured at package init, before main applies -m or
// a loaded configuration. DefaultRawConfig is constant except for
// GeodataMode, which reads geodata's mutable global; the schema documents
// the built-in default, so it neither leaks the loaded configuration nor
// races with SetGeodataMode.
var schemaDefaultConfig = func() cfg.RawConfig {
	raw := *cfg.DefaultRawConfig()
	raw.GeodataMode = false
	return raw
}()

func buildSchemaResponse() (*schemaResponse, error) {
	document, err := buildSchemaDocument()
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(document)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])[:16]
	return &schemaResponse{json: data, gzip: gzipBytes(data), hash: hash}, nil
}

func schemaRouter() http.Handler {
	r := chi.NewRouter()
	r.Get("/", redirectSchema)
	r.Get("/{hash}", getSchema)
	return r
}

func redirectSchema(w http.ResponseWriter, r *http.Request) {
	response, err := schemaCache()
	if err != nil {
		renderSchemaError(w, err)
		return
	}
	// Relative, so the redirect also works behind a reverse proxy that serves
	// the controller under a path prefix.
	target := "schema/" + response.hash
	if strings.HasSuffix(r.URL.Path, "/") {
		target = response.hash
	}
	redirectRelative(w, target)
}

// redirectRelative sends a 302 with Location exactly as given; http.Redirect
// would rewrite a relative target into an absolute path. The redirect points
// at a hash that changes between builds, so it is never stored.
func redirectRelative(w http.ResponseWriter, target string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Location", target)
	w.WriteHeader(http.StatusFound)
}

func getSchema(w http.ResponseWriter, r *http.Request) {
	response, err := schemaCache()
	if err != nil {
		renderSchemaError(w, err)
		return
	}
	if chi.URLParam(r, "hash") != response.hash {
		redirectRelative(w, response.hash)
		return
	}
	// Added, never Set, so the CORS middleware's Vary: Origin survives beside
	// the encoding this client negotiated, on compressed and plain responses.
	w.Header().Add("Vary", "Accept-Encoding")
	compressed := acceptsGzip(r.Header.Values("Accept-Encoding"))
	etag := `"` + response.hash + `"`
	if compressed {
		// The gzip and plain bodies are different representations, so they
		// need different strong validators.
		etag = `"` + response.hash + `-gzip` + `"`
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "private, max-age=31536000, immutable")
	w.Header().Set("ETag", etag)
	if matchesETag(r.Header.Values("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if compressed {
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(response.gzip)
		return
	}
	_, _ = w.Write(response.json)
}

func renderSchemaError(w http.ResponseWriter, err error) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusInternalServerError)
	_, _ = w.Write([]byte(err.Error()))
}

func buildSchemaDocument() (*schemaDocument, error) {
	configSchema, err := buildConfigSchema()
	if err != nil {
		return nil, err
	}
	columns, err := buildConnectionColumns()
	if err != nil {
		return nil, err
	}
	return &schemaDocument{
		Version:     schemaVersion,
		Mihomo:      C.Version,
		Config:      configSchema,
		Connections: schemaConnections{Columns: columns},
		Endpoints:   controllerEndpoints(embedMode),
		Navigation:  controllerNavigation(),
	}, nil
}

func buildConfigSchema() (*configschema.Node, error) {
	reflector := &configschema.Reflector{Enums: schemaEnums()}
	root, err := reflector.Schema(schemaDefaultConfig, "yaml")
	if err != nil {
		return nil, err
	}
	root.Type = "object"
	root.Schema = "https://json-schema.org/draft/2020-12/schema"
	root.Defs = configschema.NewOrderedMap()

	if err := addProxySchemas(reflector, root.Defs); err != nil {
		return nil, err
	}
	if err := addProxyGroupSchemas(reflector, root.Defs); err != nil {
		return nil, err
	}
	if err := addListenerSchemas(reflector, root.Defs); err != nil {
		return nil, err
	}
	if err := addProviderSchemas(reflector, root.Defs); err != nil {
		return nil, err
	}
	addRuleSchema(root.Defs)

	overrideConfigProperties(root.Properties)
	applyConfigAnnotations(root.Properties, "")
	applyRuntimeProperties(root.Properties, "", runtimeConfigPaths())
	return root, nil
}

func addProxySchemas(reflector *configschema.Reflector, defs *configschema.OrderedMap) error {
	smux, err := reflector.Schema(outbound.SingMuxOption{}, "proxy")
	if err != nil {
		return err
	}
	smux.Title = "smux"
	defs.Set("smux", smux)

	refs := make([]*configschema.Node, 0, len(adapter.ProxyOptionTypes()))
	for _, option := range adapter.ProxyOptionTypes() {
		node, err := reflector.Schema(option.Value, "proxy")
		if err != nil {
			return err
		}
		withConstType(node, option.Name)
		node.Title = option.Name
		// ParseProxy decodes smux for every proxy type after the switch.
		node.Properties.Set("smux", &configschema.Node{Ref: "#/$defs/smux"})
		defs.Set("proxy."+option.Name, node)
		refs = append(refs, &configschema.Node{Ref: "#/$defs/proxy." + option.Name})
	}
	defs.Set("proxy", &configschema.Node{
		OneOf:         refs,
		Discriminator: "type",
	})
	return nil
}

func addProxyGroupSchemas(reflector *configschema.Reflector, defs *configschema.OrderedMap) error {
	common, err := reflector.Schema(outboundgroup.GroupCommonOption{Lazy: true}, "group")
	if err != nil {
		return err
	}
	refs := make([]*configschema.Node, 0, len(outboundgroup.ProxyGroupOptionTypes()))
	for _, option := range outboundgroup.ProxyGroupOptionTypes() {
		optionNode, err := reflector.Schema(option.Value, "group")
		if err != nil {
			return err
		}
		node := mergeSchema(common, optionNode)
		withConstType(node, option.Name)
		node.Title = option.Name
		defs.Set("proxy-group."+option.Name, node)
		refs = append(refs, &configschema.Node{Ref: "#/$defs/proxy-group." + option.Name})
	}
	defs.Set("proxy-group", &configschema.Node{
		OneOf:         refs,
		Discriminator: "type",
	})
	return nil
}

func addListenerSchemas(reflector *configschema.Reflector, defs *configschema.OrderedMap) error {
	refs := make([]*configschema.Node, 0, len(listener.ListenerOptionTypes()))
	for _, option := range listener.ListenerOptionTypes() {
		node, err := reflector.Schema(option.Value, "inbound")
		if err != nil {
			return err
		}
		withConstType(node, option.Name)
		node.Title = option.Name
		defs.Set("listener."+option.Name, node)
		refs = append(refs, &configschema.Node{Ref: "#/$defs/listener." + option.Name})
	}
	defs.Set("listener", &configschema.Node{
		OneOf:         refs,
		Discriminator: "type",
	})
	return nil
}

func addProviderSchemas(reflector *configschema.Reflector, defs *configschema.OrderedMap) error {
	proxyProvider, err := reflector.Schema(provider.ProxyProviderSchema(), "provider")
	if err != nil {
		return err
	}
	proxyProvider.Title = "Proxy provider"
	if payload, ok := proxyProvider.Properties.Get("payload"); ok {
		// A provider payload lists complete proxy definitions.
		payload.Items = &configschema.Node{Ref: "#/$defs/proxy"}
	}
	defs.Set("proxy-provider", proxyProvider)

	ruleProvider, err := reflector.Schema(ruleprovider.RuleProviderSchema(), "provider")
	if err != nil {
		return err
	}
	ruleProvider.Title = "Rule provider"
	defs.Set("rule-provider", ruleProvider)
	return nil
}

func addRuleSchema(defs *configschema.OrderedMap) {
	ruleTypes := rules.RuleTypes()
	types := make([]configschema.RuleType, 0, len(ruleTypes))
	for _, rule := range ruleTypes {
		types = append(types, configschema.RuleType{
			Name:    rule.Name,
			Payload: rule.Payload,
			Params:  rule.Params,
		})
	}
	defs.Set("rule", &configschema.Node{
		Type:      "string",
		RuleTypes: types,
	})
}

func withConstType(node *configschema.Node, typeName string) {
	properties := configschema.NewOrderedMap()
	properties.Set("type", &configschema.Node{Const: typeName})
	if node.Properties != nil {
		for _, key := range node.Properties.Keys() {
			if key == "type" {
				continue
			}
			value, _ := node.Properties.Get(key)
			properties.Set(key, value)
		}
	}
	node.Type = "object"
	node.Properties = properties
	if !stringInSlice(node.Required, "type") {
		node.Required = append([]string{"type"}, node.Required...)
	}
}

func mergeSchema(base, extra *configschema.Node) *configschema.Node {
	node := &configschema.Node{Type: "object", Properties: configschema.NewOrderedMap()}
	for _, source := range []*configschema.Node{base, extra} {
		if source == nil {
			continue
		}
		if source.Properties != nil {
			for _, key := range source.Properties.Keys() {
				value, _ := source.Properties.Get(key)
				node.Properties.Set(key, value)
			}
		}
		for _, key := range source.Required {
			if !stringInSlice(node.Required, key) {
				node.Required = append(node.Required, key)
			}
		}
	}
	return node
}

func overrideConfigProperties(properties *configschema.OrderedMap) {
	setRefArray := func(key, ref string) {
		if node, ok := properties.Get(key); ok {
			node.Items = &configschema.Node{Ref: ref}
		}
	}
	setRefArray("proxies", "#/$defs/proxy")
	setRefArray("proxy-groups", "#/$defs/proxy-group")
	setRefArray("listeners", "#/$defs/listener")
	setRefArray("rules", "#/$defs/rule")

	// Listener ports; PATCH /configs rebuilds the listener on the new value,
	// so an out-of-range port would close a working one.
	zero, maxPort := 0.0, 65535.0
	for _, key := range []string{"port", "socks-port", "redir-port", "tproxy-port", "mixed-port"} {
		if node, ok := properties.Get(key); ok {
			node.Minimum = &zero
			node.Maximum = &maxPort
		}
	}

	if node, ok := properties.Get("proxy-providers"); ok {
		node.AdditionalProperties = &configschema.Node{Ref: "#/$defs/proxy-provider"}
	}
	if node, ok := properties.Get("rule-providers"); ok {
		node.AdditionalProperties = &configschema.Node{Ref: "#/$defs/rule-provider"}
	}
	if node, ok := properties.Get("sub-rules"); ok {
		node.AdditionalProperties = &configschema.Node{
			Type:  "array",
			Items: &configschema.Node{Ref: "#/$defs/rule"},
		}
	}
	if node, ok := properties.Get("hosts"); ok {
		node.AdditionalProperties = &configschema.Node{
			AnyOf: []*configschema.Node{
				{Type: "string"},
				{Type: "array", Items: &configschema.Node{Type: "string"}},
			},
		}
	}
	if dns, ok := properties.Get("dns"); ok {
		for _, key := range []string{"nameserver-policy", "proxy-server-nameserver-policy"} {
			// Parsed as a per-domain map of nameserver selections, each a
			// nameserver URL or a list of them, like hosts entries.
			if node, ok := dns.Properties.Get(key); ok {
				node.Type = "object"
				node.GoType = ""
				node.AdditionalProperties = &configschema.Node{
					AnyOf: []*configschema.Node{
						{Type: "string"},
						{Type: "array", Items: &configschema.Node{Type: "string"}},
					},
				}
			}
		}
	}
}

func schemaEnums() map[reflect.Type][]string {
	return map[reflect.Type][]string{
		reflect.TypeOf(tunnel.Rule):       enumNames(tunnel.ModeMapping),
		reflect.TypeOf(log.INFO):          enumNames(log.LogLevelMapping),
		reflect.TypeOf(C.DNSNormal):       enumNames(C.DNSModeMapping),
		reflect.TypeOf(C.FilterBlackList): enumNames(C.FilterModeMapping),
		reflect.TypeOf(C.TunMips):         enumNames(C.StackTypeMapping),
		reflect.TypeOf(process.FindProcessStrict): enumNamesSlice([]process.FindProcessMode{
			process.FindProcessStrict, process.FindProcessAlways, process.FindProcessOff,
		}),
		reflect.TypeOf(C.DualStack): enumNamesSlice([]C.DNSPrefer{
			C.DualStack, C.IPv4Only, C.IPv6Only, C.IPv4Prefer, C.IPv6Prefer,
		}),
		reflect.TypeOf(C.TCP): enumNamesSlice([]C.NetWork{C.TCP, C.UDP, C.ALLNet}),
		reflect.TypeOf(C.HTTP): enumNamesSlice([]C.Type{
			C.HTTP, C.HTTPS, C.SOCKS4, C.SOCKS5, C.SHADOWSOCKS, C.SNELL, C.VMESS,
			C.VLESS, C.REDIR, C.TPROXY, C.TROJAN, C.TUNNEL, C.TUN, C.TUIC,
			C.HYSTERIA2, C.ANYTLS, C.MIERU, C.SUDOKU, C.TRUSTTUNNEL, C.SHADOWQUIC,
			C.INNER,
		}),
	}
}

func enumNames[T ~int32 | ~int](mapping map[string]T) []string {
	names := make([]string, 0, len(mapping))
	for name := range mapping {
		names = append(names, name)
	}
	return names
}

type stringer interface {
	String() string
}

func enumNamesSlice[T stringer](values []T) []string {
	names := make([]string, 0, len(values))
	for _, value := range values {
		names = append(names, value.String())
	}
	return names
}

func runtimeConfigPaths() map[string]bool {
	paths := make(map[string]bool)
	schemaType := reflect.TypeOf(configSchema{})
	for i := 0; i < schemaType.NumField(); i++ {
		field := schemaType.Field(i)
		key, _, _ := jsonTag(field)
		if key == "" || key == "-" {
			continue
		}
		switch key {
		case "tuic-server":
			// GET /configs reports an empty object while the TUIC listener
			// is stopped, so editing the reported values would wipe the
			// saved listen address, certificate and private key.
			continue
		case "sniffing", "tcptun-config", "udptun-config":
			// PATCH /configs accepts these keys, but the config schema has
			// no property for them (sniffer.enable covers sniffing).
			continue
		case "ss-config", "vmess-config":
			// GET /configs returns the listener state as JSON, not the
			// ss:// or vmess:// URL PATCH expects, so they do not round
			// trip.
			continue
		}
		if key == "tun" {
			tunType := field.Type
			for tunType.Kind() == reflect.Pointer {
				tunType = tunType.Elem()
			}
			for j := 0; j < tunType.NumField(); j++ {
				subKey, _, _ := jsonTag(tunType.Field(j))
				if subKey != "" && subKey != "-" {
					paths["tun."+subKey] = true
				}
			}
			continue
		}
		paths[key] = true
	}
	return paths
}

func applyRuntimeProperties(properties *configschema.OrderedMap, prefix string, paths map[string]bool) {
	if properties == nil {
		return
	}
	for _, key := range properties.Keys() {
		node, _ := properties.Get(key)
		path := key
		if prefix != "" {
			path = prefix + "." + key
		}
		if paths[path] {
			node.Runtime = true
		}
		if node.Properties != nil {
			applyRuntimeProperties(node.Properties, path, paths)
		}
	}
}

func applyConfigAnnotations(properties *configschema.OrderedMap, prefix string) {
	if properties == nil {
		return
	}
	for _, key := range properties.Keys() {
		node, _ := properties.Get(key)
		path := key
		if prefix != "" {
			path = prefix + "." + key
		}
		if annotation, ok := configAnnotations[path]; ok {
			if annotation.Title != "" {
				node.Title = annotation.Title
			}
			if annotation.Description != "" {
				node.Description = annotation.Description
			}
			if annotation.Section != "" {
				node.Section = annotation.Section
			}
		}
		if node.Properties != nil {
			applyConfigAnnotations(node.Properties, path)
		}
	}
}

func jsonTag(field reflect.StructField) (name string, omitempty, asString bool) {
	tag := field.Tag.Get("json")
	if tag == "-" {
		return "-", false, false
	}
	name = tag
	for i, part := range splitTag(tag) {
		if i == 0 {
			name = part
		} else if part == "omitempty" {
			omitempty = true
		} else if part == "string" {
			// encoding/json serialises numbers and booleans as strings.
			asString = true
		}
	}
	if name == "" {
		name = field.Name
	}
	return name, omitempty, asString
}

func splitTag(tag string) []string {
	var parts []string
	start := 0
	for i := 0; i <= len(tag); i++ {
		if i == len(tag) || tag[i] == ',' {
			parts = append(parts, tag[start:i])
			start = i + 1
		}
	}
	return parts
}

func stringInSlice(values []string, value string) bool {
	for _, existing := range values {
		if existing == value {
			return true
		}
	}
	return false
}

func acceptsGzip(values []string) bool {
	for _, header := range values {
		for _, part := range splitComma(header) {
			coding, params, _ := strings.Cut(part, ";")
			switch strings.ToLower(trimSpace(coding)) {
			case "gzip", "x-gzip":
				if encodingQuality(params) > 0 {
					return true
				}
			}
		}
	}
	return false
}

// encodingQuality reads the q parameter of an Accept-Encoding member. A
// missing or malformed q counts as 1; q=0 refuses the coding.
func encodingQuality(params string) float64 {
	for _, param := range splitComma(strings.ReplaceAll(params, ";", ",")) {
		name, value, found := strings.Cut(param, "=")
		if !found || !strings.EqualFold(trimSpace(name), "q") {
			continue
		}
		quality, err := strconv.ParseFloat(trimSpace(value), 64)
		if err != nil {
			return 1
		}
		return quality
	}
	return 1
}

// matchesETag reports whether an If-None-Match list selects the served
// representation, comparing weak validators as equal.
func matchesETag(values []string, etag string) bool {
	for _, header := range values {
		for _, part := range splitComma(header) {
			if part == "*" {
				return true
			}
			if strings.HasPrefix(part, "W/") {
				part = part[2:]
			}
			if part == etag {
				return true
			}
		}
	}
	return false
}

func splitComma(value string) []string {
	var parts []string
	start := 0
	for i := 0; i <= len(value); i++ {
		if i == len(value) || value[i] == ',' {
			part := trimSpace(value[start:i])
			if part != "" {
				parts = append(parts, part)
			}
			start = i + 1
		}
	}
	return parts
}

func trimSpace(value string) string {
	start := 0
	end := len(value)
	for start < end && (value[start] == ' ' || value[start] == '\t') {
		start++
	}
	for end > start && (value[end-1] == ' ' || value[end-1] == '\t') {
		end--
	}
	return value[start:end]
}
