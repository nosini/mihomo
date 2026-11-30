package route

// schemaNavItem is one entry of the dashboard's navigation. Dashboards map
// the ids they know (overview, proxies, rules, connections, logs, settings) to
// their own pages and skip ids they don't, so a newer build can add entries
// without breaking an older dashboard. An item with Endpoint is a generic
// page showing that status endpoint.
type schemaNavItem struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Icon     string   `json:"icon,omitempty"`
	Endpoint string   `json:"endpoint,omitempty"`
	Sections []string `json:"sections,omitempty"`
}

// settingsSections is the order of the x-section groups on the settings page.
// The proxies and rules sections are left out: their keys have their own
// pages and none of them can be changed at runtime.
var settingsSections = []string{
	"general", "inbound", "process", "dns", "tun",
	"sniffer", "geodata", "controller", "advanced",
}

func controllerNavigation() []schemaNavItem {
	return []schemaNavItem{
		{ID: "overview", Title: "Overview", Icon: "home"},
		{ID: "proxies", Title: "Proxies", Icon: "globe"},
		{ID: "rules", Title: "Rules", Icon: "ruler"},
		{ID: "connections", Title: "Connections", Icon: "network"},
		{ID: "logs", Title: "Logs", Icon: "file-stack"},
		{ID: "settings", Title: "Settings", Icon: "settings", Sections: settingsSections},
		{ID: "process-lookup", Title: "Process lookup", Icon: "cpu", Endpoint: "/process-lookup"},
	}
}
