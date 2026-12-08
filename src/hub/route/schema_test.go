package route

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/metacubex/mihomo/component/configschema"
	"github.com/metacubex/mihomo/component/geodata"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
)

// TestSchemaHTTP exercises the endpoint through the real router, so the CORS
// middleware and authentication wrap it exactly as they do in production.
func TestSchemaHTTP(t *testing.T) {
	response, err := schemaCache()
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(router(false, "secret", "", Cors{
		AllowOrigins: []string{"http://localhost:3000", "http://localhost:3001"},
	}))
	defer server.Close()
	client := server.Client()
	// Go's transport transparently negotiates gzip; disable it so each case
	// controls its own Accept-Encoding.
	if transport, ok := client.Transport.(*http.Transport); ok {
		transport = transport.Clone()
		transport.DisableCompression = true
		client.Transport = transport
	}
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}

	get := func(t *testing.T, path string, headers map[string][]string) *http.Response {
		t.Helper()
		request, err := http.NewRequest(http.MethodGet, server.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		for key, values := range headers {
			for _, value := range values {
				request.Header.Add(key, value)
			}
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { response.Body.Close() })
		return response
	}
	auth := map[string][]string{"Authorization": {"Bearer secret"}}

	// The schema sits inside the authenticated group like every other route.
	for _, path := range []string{"/schema", "/schema/", "/schema/" + response.hash} {
		unauthorized := get(t, path, nil)
		if unauthorized.StatusCode != http.StatusUnauthorized {
			t.Fatalf("GET %s without the secret status = %d", path, unauthorized.StatusCode)
		}
	}

	root := get(t, "/schema", auth)
	if root.StatusCode != http.StatusFound {
		t.Fatalf("GET /schema status = %d", root.StatusCode)
	}
	// Relative to /schema, so it resolves to /schema/<hash> under any prefix.
	if location := root.Header.Get("Location"); location != "schema/"+response.hash {
		t.Fatalf("redirect location = %q", location)
	}
	if cacheControl := root.Header.Get("Cache-Control"); cacheControl != "no-store" {
		t.Fatalf("GET /schema cache control = %q", cacheControl)
	}
	slash := get(t, "/schema/", auth)
	if slash.StatusCode != http.StatusFound || slash.Header.Get("Location") != response.hash {
		t.Fatalf("GET /schema/ status = %d, location = %q", slash.StatusCode, slash.Header.Get("Location"))
	}
	if cacheControl := slash.Header.Get("Cache-Control"); cacheControl != "no-store" {
		t.Fatalf("GET /schema/ cache control = %q", cacheControl)
	}
	wrong := get(t, "/schema/0000000000000000", auth)
	if wrong.StatusCode != http.StatusFound || wrong.Header.Get("Location") != response.hash {
		t.Fatalf("wrong hash status = %d, location = %q", wrong.StatusCode, wrong.Header.Get("Location"))
	}
	if cacheControl := wrong.Header.Get("Cache-Control"); cacheControl != "no-store" {
		t.Fatalf("wrong hash cache control = %q", cacheControl)
	}

	current := get(t, "/schema/"+response.hash, map[string][]string{
		"Authorization": {"Bearer secret"},
		"Origin":        {"http://localhost:3000"},
	})
	body, _ := io.ReadAll(current.Body)
	if current.StatusCode != http.StatusOK {
		t.Fatalf("GET /schema/%s status = %d", response.hash, current.StatusCode)
	}
	if got := current.Header.Get("Content-Type"); got != "application/json" {
		t.Errorf("content type = %q", got)
	}
	if got := current.Header.Get("Cache-Control"); got != "private, max-age=31536000, immutable" {
		t.Errorf("cache control = %q", got)
	}
	if got := current.Header.Get("ETag"); got != `"`+response.hash+`"` {
		t.Errorf("etag = %q", got)
	}
	// The CORS middleware varies on Origin; the handler must keep that and
	// also vary on the encoding it negotiated.
	if got := current.Header["Vary"]; !equalStrings(got, []string{"Origin", "Accept-Encoding"}) {
		t.Errorf("vary = %v", got)
	}
	if got := current.Header.Get("Access-Control-Allow-Origin"); got != "http://localhost:3000" {
		t.Errorf("allow origin = %q", got)
	}
	if !json.Valid(body) {
		t.Error("body is not valid JSON")
	}

	gzipCases := []struct {
		name     string
		encoding []string
		wantGzip bool
	}{
		{"no header", nil, false},
		{"plain", []string{"gzip"}, true},
		{"params", []string{"br;q=1.0, gzip;q=0.8"}, true},
		{"explicit quality", []string{"gzip;q=1.0"}, true},
		{"case insensitive", []string{"GZIP"}, true},
		{"x-gzip", []string{"x-gzip"}, true},
		{"other codings", []string{"deflate, br"}, false},
		{"refused", []string{"gzip;q=0"}, false},
		{"refused padded", []string{"gzip;q=0.000"}, false},
		{"refused first", []string{"gzip;q=0, br"}, false},
		{"split headers", []string{"br", "gzip"}, true},
	}
	for _, testCase := range gzipCases {
		headers := map[string][]string{
			"Authorization":   {"Bearer secret"},
			"Accept-Encoding": testCase.encoding,
		}
		negotiated := get(t, "/schema/"+response.hash, headers)
		encoding := negotiated.Header.Get("Content-Encoding")
		etag := negotiated.Header.Get("ETag")
		if testCase.wantGzip {
			if encoding != "gzip" {
				t.Errorf("%s: content encoding = %q", testCase.name, encoding)
			}
			if etag != `"`+response.hash+`-gzip`+`"` {
				t.Errorf("%s: etag = %q", testCase.name, etag)
			}
		} else {
			if encoding != "" {
				t.Errorf("%s: content encoding = %q", testCase.name, encoding)
			}
			if etag != `"`+response.hash+`"` {
				t.Errorf("%s: etag = %q", testCase.name, etag)
			}
		}
		if got := negotiated.Header["Vary"]; !equalStrings(got, []string{"Origin", "Accept-Encoding"}) {
			t.Errorf("%s: vary = %v", testCase.name, got)
		}
	}

	compressed := get(t, "/schema/"+response.hash, map[string][]string{
		"Authorization":   {"Bearer secret"},
		"Accept-Encoding": {"gzip"},
	})
	if got := compressed.Header.Get("Content-Encoding"); got != "gzip" {
		t.Fatalf("content encoding = %q", got)
	}
	reader, err := gzip.NewReader(compressed.Body)
	if err != nil {
		t.Fatal(err)
	}
	uncompressed, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(uncompressed, body) {
		t.Error("gzip body differs from plain body")
	}

	// If-None-Match matching the served variant revalidates.
	notModified := get(t, "/schema/"+response.hash, map[string][]string{
		"Authorization": {"Bearer secret"},
		"If-None-Match": {`"` + response.hash + `"`},
	})
	if notModified.StatusCode != http.StatusNotModified {
		t.Fatalf("identity revalidation status = %d", notModified.StatusCode)
	}
	gzipRevalidated := get(t, "/schema/"+response.hash, map[string][]string{
		"Authorization":   {"Bearer secret"},
		"Accept-Encoding": {"gzip"},
		"If-None-Match":   {`"` + response.hash + `-gzip` + `"`},
	})
	if gzipRevalidated.StatusCode != http.StatusNotModified {
		t.Fatalf("gzip revalidation status = %d", gzipRevalidated.StatusCode)
	}
	star := get(t, "/schema/"+response.hash, map[string][]string{
		"Authorization": {"Bearer secret"},
		"If-None-Match": {"*"},
	})
	if star.StatusCode != http.StatusNotModified {
		t.Fatalf("If-None-Match * status = %d", star.StatusCode)
	}
	// A validator for the other variant still returns the full body.
	mismatched := get(t, "/schema/"+response.hash, map[string][]string{
		"Authorization":   {"Bearer secret"},
		"Accept-Encoding": {"gzip"},
		"If-None-Match":   {`"` + response.hash + `"`},
	})
	if mismatched.StatusCode != http.StatusOK {
		t.Fatalf("mismatched revalidation status = %d", mismatched.StatusCode)
	}
}

func equalStrings(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

func TestBuildSchemaDocument(t *testing.T) {
	document, err := buildSchemaDocument()
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("document is not valid JSON: %v", err)
	}
	if document.Version != 1 {
		t.Fatalf("version = %d", document.Version)
	}
	if document.Mihomo == "" {
		t.Fatal("mihomo version is empty")
	}

	config := document.Config
	proxies := mustProperty(t, config, "proxies")
	if proxies.Items == nil || proxies.Items.Ref != "#/$defs/proxy" {
		t.Fatalf("proxies items = %+v", proxies.Items)
	}
	for _, path := range []string{"mode", "log-level", "allow-lan", "tun.enable", "tun.stack"} {
		if !mustPath(t, config, path).Runtime {
			t.Errorf("%s is not marked x-runtime", path)
		}
	}
	for _, path := range []string{"dns", "proxies"} {
		if mustPath(t, config, path).Runtime {
			t.Errorf("%s must not be marked x-runtime", path)
		}
	}

	for _, name := range []string{"proxy.ss", "proxy.direct", "listener.mixed", "proxy-group.select"} {
		if _, ok := config.Defs.Get(name); !ok {
			t.Errorf("missing $defs/%s", name)
		}
	}
	ruleDef, ok := config.Defs.Get("rule")
	if !ok {
		t.Fatal("missing rule definition")
	}
	foundFlatpak, foundSystemd := false, false
	for _, rule := range ruleDef.RuleTypes {
		switch rule.Name {
		case "FLATPAK-APP":
			foundFlatpak = true
		case "SYSTEMD-UNIT":
			foundSystemd = true
		}
	}
	if !foundFlatpak || !foundSystemd {
		t.Errorf("rule types missing our rules: flatpak=%v systemd=%v", foundFlatpak, foundSystemd)
	}

	foundColumn := false
	for _, column := range document.Connections.Columns {
		if column.Key == "metadata.flatpakApp" {
			foundColumn = true
		}
	}
	if !foundColumn {
		t.Error("missing metadata.flatpakApp connection column")
	}

	checkRefs(t, decoded, decoded)
}

// The schema documents the built-in defaults, never the loaded
// configuration, so flipping geodata mode must not change it.
func TestSchemaIgnoresGeodataMode(t *testing.T) {
	before, err := buildSchemaResponse()
	if err != nil {
		t.Fatal(err)
	}
	geodata.SetGeodataMode(true)
	t.Cleanup(func() { geodata.SetGeodataMode(false) })
	after, err := buildSchemaResponse()
	if err != nil {
		t.Fatal(err)
	}
	if before.hash != after.hash {
		t.Fatalf("schema hash changed with geodata mode: %s != %s", before.hash, after.hash)
	}
	if !bytes.Equal(before.json, after.json) {
		t.Fatal("schema document changed with geodata mode")
	}
	document, err := buildSchemaDocument()
	if err != nil {
		t.Fatal(err)
	}
	if node := mustPath(t, document.Config, "geodata-mode"); node.Default != nil {
		t.Fatalf("geodata-mode default = %v", node.Default)
	}
}

// Every default emitted next to an enum must be one of that enum's values.
func TestEnumDefaultsAreEnumMembers(t *testing.T) {
	document, err := buildSchemaDocument()
	if err != nil {
		t.Fatal(err)
	}
	checkEnumDefaults(t, make(map[*configschema.Node]bool), document.Config)

	// The tun stack enum is lowercase while its type spells values in mixed
	// case; the default must still be reported, using the enum's spelling.
	if node := mustPath(t, document.Config, "tun.stack"); node.Default != "mips" {
		t.Fatalf("tun.stack default = %v, want mips", node.Default)
	}
	listenerTun, ok := document.Config.Defs.Get("listener.tun")
	if !ok {
		t.Fatal("missing $defs/listener.tun")
	}
	stack, ok := listenerTun.Properties.Get("stack")
	if !ok {
		t.Fatal("missing listener.tun stack")
	}
	if stack.Default != "mips" {
		t.Fatalf("listener.tun stack default = %v, want mips", stack.Default)
	}
}

func checkEnumDefaults(t *testing.T, seen map[*configschema.Node]bool, node *configschema.Node) {
	t.Helper()
	if node == nil || seen[node] {
		return
	}
	seen[node] = true
	if len(node.Enum) > 0 && node.Default != nil {
		text, _ := node.Default.(string)
		if !slices.Contains(node.Enum, text) {
			t.Errorf("default %q is not one of enum %v", text, node.Enum)
		}
	}
	for _, key := range node.Properties.Keys() {
		child, _ := node.Properties.Get(key)
		checkEnumDefaults(t, seen, child)
	}
	for _, key := range node.Defs.Keys() {
		child, _ := node.Defs.Get(key)
		checkEnumDefaults(t, seen, child)
	}
	checkEnumDefaults(t, seen, node.Items)
	checkEnumDefaults(t, seen, node.AdditionalProperties)
	for _, child := range node.OneOf {
		checkEnumDefaults(t, seen, child)
	}
	for _, child := range node.AnyOf {
		checkEnumDefaults(t, seen, child)
	}
}

// Every path marked x-runtime must be a property of the config schema, or
// the dashboard would offer a control PATCH /configs cannot fill.
func TestRuntimePathsResolve(t *testing.T) {
	document, err := buildSchemaDocument()
	if err != nil {
		t.Fatal(err)
	}
	paths := runtimeConfigPaths()
	if len(paths) == 0 {
		t.Fatal("no runtime paths")
	}
	for path := range paths {
		current := document.Config
		found := true
		for _, part := range strings.Split(path, ".") {
			child, ok := current.Properties.Get(part)
			if !ok {
				t.Errorf("runtime path %q has no config property %q", path, part)
				found = false
				break
			}
			current = child
		}
		if found && !current.Runtime {
			t.Errorf("runtime path %q was not marked x-runtime", path)
		}
	}
	// Keys PATCH /configs accepts but the schema deliberately leaves alone.
	for _, path := range []string{"tuic-server", "ss-config", "vmess-config", "sniffing", "tcptun-config", "udptun-config"} {
		if paths[path] {
			t.Errorf("%q must not be a runtime path", path)
		}
	}
	for _, path := range []string{"tuic-server", "ss-config", "vmess-config"} {
		if mustPath(t, document.Config, path).Runtime {
			t.Errorf("%q is marked x-runtime", path)
		}
	}
	// Ports are bounded so a dashboard cannot tear down a listener with an
	// invalid value.
	for _, key := range []string{"port", "socks-port", "redir-port", "tproxy-port", "mixed-port"} {
		node := mustProperty(t, document.Config, key)
		if node.Minimum == nil || *node.Minimum != 0 {
			t.Errorf("%s minimum = %v", key, node.Minimum)
		}
		if node.Maximum == nil || *node.Maximum != 65535 {
			t.Errorf("%s maximum = %v", key, node.Maximum)
		}
	}
}

// Nameserver policies parse as per-domain maps of nameserver selections,
// and a provider payload lists complete proxy definitions.
func TestNameserverPolicyAndPayload(t *testing.T) {
	document, err := buildSchemaDocument()
	if err != nil {
		t.Fatal(err)
	}
	dns := mustProperty(t, document.Config, "dns")
	for _, key := range []string{"nameserver-policy", "proxy-server-nameserver-policy"} {
		node := mustProperty(t, dns, key)
		if node.Type != "object" {
			t.Errorf("dns.%s type = %q", key, node.Type)
		}
		if node.GoType != "" {
			t.Errorf("dns.%s go type = %q", key, node.GoType)
		}
		value := node.AdditionalProperties
		if value == nil || len(value.AnyOf) != 2 ||
			value.AnyOf[0].Type != "string" ||
			value.AnyOf[1].Type != "array" || value.AnyOf[1].Items == nil || value.AnyOf[1].Items.Type != "string" {
			t.Errorf("dns.%s additional properties = %+v", key, value)
		}
	}
	proxyProvider, ok := document.Config.Defs.Get("proxy-provider")
	if !ok {
		t.Fatal("missing $defs/proxy-provider")
	}
	payload := mustProperty(t, proxyProvider, "payload")
	if payload.Items == nil || payload.Items.Ref != "#/$defs/proxy" {
		t.Errorf("proxy provider payload items = %+v", payload.Items)
	}
}

// The columns must carry their documentation, cover every annotation and
// serialise json ",string" ports as strings.
func TestConnectionColumns(t *testing.T) {
	document, err := buildSchemaDocument()
	if err != nil {
		t.Fatal(err)
	}
	columns := map[string]schemaColumn{}
	for _, column := range document.Connections.Columns {
		if column.Description == "" {
			t.Errorf("column %q has no description", column.Key)
		}
		columns[column.Key] = column
	}
	for path := range connectionAnnotations {
		if _, ok := columns[path]; !ok {
			t.Errorf("connection annotation %q matches no column", path)
		}
	}
	if _, ok := columns["metadata.host"]; !ok {
		t.Error("missing metadata.host column")
	}
	for _, key := range []string{"metadata.sourcePort", "metadata.destinationPort", "metadata.inboundPort"} {
		column, ok := columns[key]
		if !ok {
			t.Fatalf("missing column %q", key)
		}
		if column.Type != "string" {
			t.Errorf("%s type = %q, want string", key, column.Type)
		}
	}
	// Column formats survive into the document for editors that use them.
	if column := columns["metadata.sourceIP"]; column.Format != "ip" {
		t.Errorf("metadata.sourceIP format = %q, want ip", column.Format)
	}
}

// ParseProxy decodes a sing-mux option on every proxy type after its
// switch, so every variant must carry the shared definition.
func TestSmuxOnEveryProxy(t *testing.T) {
	document, err := buildSchemaDocument()
	if err != nil {
		t.Fatal(err)
	}
	smux, ok := document.Config.Defs.Get("smux")
	if !ok {
		t.Fatal("missing $defs/smux")
	}
	if enabled := mustProperty(t, smux, "enabled"); enabled.Type != "boolean" {
		t.Fatalf("smux enabled type = %q", enabled.Type)
	}
	proxyUnion, ok := document.Config.Defs.Get("proxy")
	if !ok {
		t.Fatal("missing $defs/proxy")
	}
	for _, ref := range proxyUnion.OneOf {
		name := strings.TrimPrefix(ref.Ref, "#/$defs/proxy.")
		variant, ok := document.Config.Defs.Get("proxy." + name)
		if !ok {
			t.Fatalf("missing $defs/proxy.%s", name)
		}
		if smuxRef := mustProperty(t, variant, "smux"); smuxRef.Ref != "#/$defs/smux" {
			t.Errorf("proxy.%s smux = %+v", name, smuxRef)
		}
	}
}

// Every group variant is merged with GroupCommonOption, which the schema
// seeds with the same defaults ParseProxyGroup decodes.
func TestProxyGroupCommonDefaults(t *testing.T) {
	document, err := buildSchemaDocument()
	if err != nil {
		t.Fatal(err)
	}
	groupUnion, ok := document.Config.Defs.Get("proxy-group")
	if !ok {
		t.Fatal("missing $defs/proxy-group")
	}
	for _, ref := range groupUnion.OneOf {
		name := strings.TrimPrefix(ref.Ref, "#/$defs/proxy-group.")
		variant, ok := document.Config.Defs.Get("proxy-group." + name)
		if !ok {
			t.Fatalf("missing $defs/proxy-group.%s", name)
		}
		if lazy := mustProperty(t, variant, "lazy"); lazy.Default != true {
			t.Errorf("proxy-group.%s lazy default = %v, want true", name, lazy.Default)
		}
	}
}

func TestUnannotated(t *testing.T) {
	document, err := buildSchemaDocument()
	if err != nil {
		t.Fatal(err)
	}
	paths := make(map[string]bool)
	collectConfigPaths(document.Config.Properties, "", paths)
	for path := range paths {
		if path == "$schema" {
			continue
		}
		if _, ok := configAnnotations[path]; !ok {
			t.Logf("unannotated config path: %s", path)
		}
	}
	for path := range configAnnotations {
		if !paths[path] {
			t.Errorf("annotation for %q does not match any config path", path)
		}
	}
}

func mustProperty(t *testing.T, node *configschema.Node, key string) *configschema.Node {
	t.Helper()
	child, ok := node.Properties.Get(key)
	if !ok {
		t.Fatalf("missing property %q", key)
	}
	return child
}

func mustPath(t *testing.T, node *configschema.Node, path string) *configschema.Node {
	t.Helper()
	current := node
	for _, part := range strings.Split(path, ".") {
		current = mustProperty(t, current, part)
	}
	return current
}

func collectConfigPaths(properties *configschema.OrderedMap, prefix string, paths map[string]bool) {
	if properties == nil {
		return
	}
	for _, key := range properties.Keys() {
		node, _ := properties.Get(key)
		path := key
		if prefix != "" {
			path = prefix + "." + key
		}
		paths[path] = true
		collectConfigPaths(node.Properties, path, paths)
	}
}

func checkRefs(t *testing.T, root, value any) {
	t.Helper()
	switch node := value.(type) {
	case map[string]any:
		if ref, ok := node["$ref"].(string); ok {
			if !strings.HasPrefix(ref, "#/$defs/") {
				t.Errorf("unexpected $ref %q", ref)
			} else if !refExists(root, strings.TrimPrefix(ref, "#/$defs/")) {
				t.Errorf("$ref %q does not resolve", ref)
			}
		}
		for _, child := range node {
			checkRefs(t, root, child)
		}
	case []any:
		for _, child := range node {
			checkRefs(t, root, child)
		}
	}
}

func refExists(document any, name string) bool {
	root, ok := document.(map[string]any)
	if !ok {
		return false
	}
	config, ok := root["config"].(map[string]any)
	if !ok {
		return false
	}
	defs, ok := config["$defs"].(map[string]any)
	if !ok {
		return false
	}
	_, ok = defs[name]
	return ok
}
