package route

import (
	"slices"
	"testing"

	"github.com/metacubex/mihomo/component/configschema"
)

func TestNavigationIsConsistent(t *testing.T) {
	endpoints := map[string]schemaEndpoint{}
	for _, endpoint := range controllerEndpoints() {
		if endpoint.Method == "GET" {
			endpoints[endpoint.Path] = endpoint
		}
	}

	seen := map[string]bool{}
	for _, item := range controllerNavigation() {
		if item.ID == "" || item.Title == "" {
			t.Errorf("navigation item %+v needs an id and a title", item)
		}
		if seen[item.ID] {
			t.Errorf("navigation id %q is listed twice", item.ID)
		}
		seen[item.ID] = true
		if item.Endpoint == "" {
			continue
		}
		endpoint, ok := endpoints[item.Endpoint]
		if !ok || endpoint.Kind != "status" {
			t.Errorf("navigation item %q points to %q, which is not a GET status endpoint", item.ID, item.Endpoint)
		}
	}
}

// Every section holding a runtime setting must be on the settings page, or the
// dashboard would have no place to show it.
func TestSettingsSectionsCoverRuntimeSettings(t *testing.T) {
	config, err := buildConfigSchema()
	if err != nil {
		t.Fatal(err)
	}
	hasRuntime := func(node *configschema.Node) bool {
		if node.Runtime {
			return true
		}
		for _, key := range node.Properties.Keys() {
			child, _ := node.Properties.Get(key)
			if child.Runtime {
				return true
			}
		}
		return false
	}
	for _, key := range config.Properties.Keys() {
		node, _ := config.Properties.Get(key)
		if hasRuntime(node) && !slices.Contains(settingsSections, node.Section) {
			t.Errorf("runtime setting %q is in section %q, which the settings page doesn't list", key, node.Section)
		}
	}
}
