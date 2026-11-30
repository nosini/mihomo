package route

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/metacubex/mihomo/component/configschema"

	"github.com/metacubex/chi"
	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
)

func schemaTestRouter() http.Handler {
	r := chi.NewRouter()
	r.Mount("/schema", schemaRouter())
	return r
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

func TestSchemaHTTP(t *testing.T) {
	response, err := schemaCache()
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(schemaTestRouter())
	defer server.Close()
	client := server.Client()
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}

	root, err := client.Get(server.URL + "/schema")
	if err != nil {
		t.Fatal(err)
	}
	root.Body.Close()
	if root.StatusCode != http.StatusFound {
		t.Fatalf("GET /schema status = %d", root.StatusCode)
	}
	// Relative to /schema, so it resolves to /schema/<hash> under any prefix.
	location := root.Header.Get("Location")
	if location != "schema/"+response.hash {
		t.Fatalf("redirect location = %q", location)
	}
	slash, err := client.Get(server.URL + "/schema/")
	if err != nil {
		t.Fatal(err)
	}
	slash.Body.Close()
	if slash.StatusCode != http.StatusFound || slash.Header.Get("Location") != response.hash {
		t.Fatalf("GET /schema/ status = %d, location = %q", slash.StatusCode, slash.Header.Get("Location"))
	}

	current, err := client.Get(server.URL + "/schema/" + response.hash)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(current.Body)
	current.Body.Close()
	if current.StatusCode != http.StatusOK {
		t.Fatalf("GET %s status = %d", location, current.StatusCode)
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
	if !json.Valid(body) {
		t.Error("body is not valid JSON")
	}

	wrong, err := client.Get(server.URL + "/schema/0000000000000000")
	if err != nil {
		t.Fatal(err)
	}
	wrong.Body.Close()
	if wrong.StatusCode != http.StatusFound || wrong.Header.Get("Location") != response.hash {
		t.Fatalf("wrong hash status = %d, location = %q", wrong.StatusCode, wrong.Header.Get("Location"))
	}

	gzipRequest, err := http.NewRequest(http.MethodGet, server.URL+"/schema/"+response.hash, nil)
	if err != nil {
		t.Fatal(err)
	}
	gzipRequest.Header.Set("Accept-Encoding", "gzip")
	compressed, err := client.Do(gzipRequest)
	if err != nil {
		t.Fatal(err)
	}
	defer compressed.Body.Close()
	if got := compressed.Header.Get("Content-Encoding"); got != "gzip" {
		t.Fatalf("content encoding = %q", got)
	}
	if got := compressed.Header.Get("Vary"); got != "Accept-Encoding" {
		t.Fatalf("vary = %q", got)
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
