package route

import (
	"slices"
	"strings"
	"testing"

	"github.com/metacubex/mihomo/component/configschema"

	"github.com/metacubex/chi"
	"github.com/metacubex/http"
)

func TestNavigationIsConsistent(t *testing.T) {
	navigation := controllerNavigation()
	sections := navigationSections(t, navigation)

	seenSections := map[string]bool{}
	for _, section := range sections {
		if section == "" {
			t.Error("settings list contains an empty section")
		}
		if seenSections[section] {
			t.Errorf("settings section %q is listed twice", section)
		}
		seenSections[section] = true
	}

	seenIDs := map[string]bool{}
	for _, item := range navigation {
		if item.ID == "" || item.Title == "" {
			t.Errorf("navigation item %+v needs an id and a title", item)
		}
		if seenIDs[item.ID] {
			t.Errorf("navigation id %q is listed twice", item.ID)
		}
		seenIDs[item.ID] = true
	}

	endpoints := controllerEndpoints(false)
	status := map[string]schemaEndpoint{}
	seenEndpoints := map[string]bool{}
	for _, endpoint := range endpoints {
		key := endpoint.Method + " " + endpoint.Path
		if seenEndpoints[key] {
			t.Errorf("endpoint %q is listed twice", key)
		}
		seenEndpoints[key] = true
		if endpoint.Method == "GET" {
			status[endpoint.Path] = endpoint
		}
	}
	for _, item := range navigation {
		if item.Endpoint == "" {
			continue
		}
		endpoint, ok := status[item.Endpoint]
		if !ok || endpoint.Kind != "status" {
			t.Errorf("navigation item %q points to %q, which is not a GET status endpoint", item.ID, item.Endpoint)
		}
	}

	// Every listed endpoint must be mounted in the router the controller
	// actually serves, checked against the real router, not a test mount.
	mounted := mountedRoutes(t, router(false, "secret", "", Cors{
		AllowOrigins: []string{"http://localhost:3000"},
	}))
	for _, endpoint := range endpoints {
		if !mounted[endpoint.Method+" "+endpoint.Path] {
			t.Errorf("listed endpoint %s %s is not mounted in the router", endpoint.Method, endpoint.Path)
		}
	}

	// Every settings section must exist on some config property.
	config, err := buildConfigSchema()
	if err != nil {
		t.Fatal(err)
	}
	usedSections := map[string]bool{}
	collectSections(config, usedSections)
	for _, section := range sections {
		if !usedSections[section] {
			t.Errorf("settings section %q matches no config property", section)
		}
	}
}

// In embed mode server.go does not mount /restart or /configs/geo, so the
// endpoint list must not advertise them.
func TestEndpointsMatchEmbedMode(t *testing.T) {
	previous := embedMode
	t.Cleanup(func() { embedMode = previous })

	embedMode = true
	mounted := mountedRoutes(t, router(false, "secret", "", Cors{}))
	endpoints := controllerEndpoints(true)
	for _, endpoint := range endpoints {
		if !mounted[endpoint.Method+" "+endpoint.Path] {
			t.Errorf("embed endpoint %s %s is not mounted in the router", endpoint.Method, endpoint.Path)
		}
		if endpoint.Path == "/restart" || endpoint.Path == "/configs/geo" {
			t.Errorf("embed mode still lists %s", endpoint.Path)
		}
	}
	for _, path := range []string{"/restart", "/configs/geo"} {
		if mounted["POST "+path] {
			t.Errorf("embed mode still mounts %s", path)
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
	sections := navigationSections(t, controllerNavigation())
	for _, key := range config.Properties.Keys() {
		node, _ := config.Properties.Get(key)
		if nodeHasRuntime(node) && !slices.Contains(sections, node.Section) {
			t.Errorf("runtime setting %q is in section %q, which the settings page doesn't list", key, node.Section)
		}
	}
}

// nodeHasRuntime reports whether node or any of its properties is a runtime
// setting, matching how deeply applyRuntimeProperties marks them.
func nodeHasRuntime(node *configschema.Node) bool {
	if node == nil {
		return false
	}
	if node.Runtime {
		return true
	}
	for _, key := range node.Properties.Keys() {
		child, _ := node.Properties.Get(key)
		if nodeHasRuntime(child) {
			return true
		}
	}
	return false
}

// navigationSections returns the settings item's section list, the order the
// dashboard shows settings sections in.
func navigationSections(t *testing.T, navigation []schemaNavItem) []string {
	t.Helper()
	for _, item := range navigation {
		if item.ID == "settings" {
			return item.Sections
		}
	}
	t.Fatal("navigation has no settings item")
	return nil
}

func mountedRoutes(t *testing.T, r *chi.Mux) map[string]bool {
	t.Helper()
	mounted := map[string]bool{}
	err := chi.Walk(r, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		// Mounted subrouters report their root handler as "/prefix/".
		mounted[method+" "+strings.TrimSuffix(route, "/")] = true
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return mounted
}

func collectSections(node *configschema.Node, sections map[string]bool) {
	if node == nil {
		return
	}
	if node.Section != "" {
		sections[node.Section] = true
	}
	for _, key := range node.Properties.Keys() {
		child, _ := node.Properties.Get(key)
		collectSections(child, sections)
	}
}
