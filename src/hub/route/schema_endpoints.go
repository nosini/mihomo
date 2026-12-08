package route

// controllerEndpoints lists the endpoints a dashboard can act on. The embed
// mode flag comes from server.go, which does not mount /restart or
// /configs/geo in embed mode; advertising them would give a 404.
func controllerEndpoints(embedMode bool) []schemaEndpoint {
	endpoints := []schemaEndpoint{
		{
			Method:      "GET",
			Path:        "/process-lookup",
			Title:       "Process lookup",
			Description: "Reports whether process lookup is working and where its answers come from.",
			Kind:        "status",
		},
		{
			Method:      "POST",
			Path:        "/cache/fakeip/flush",
			Title:       "Flush fake-IP cache",
			Description: "Drops every fake-IP mapping and its cached host names.",
			Kind:        "action",
			Confirm:     true,
		},
		{
			Method:      "POST",
			Path:        "/cache/dns/flush",
			Title:       "Flush DNS cache",
			Description: "Clears the DNS response cache; later lookups are queried again.",
			Kind:        "action",
		},
	}
	if !embedMode {
		endpoints = append(endpoints,
			schemaEndpoint{
				Method:      "POST",
				Path:        "/configs/geo",
				Title:       "Update Geo databases",
				Description: "Downloads the configured GeoIP, GeoSite and ASN databases again.",
				Kind:        "action",
			},
			schemaEndpoint{
				Method:      "POST",
				Path:        "/restart",
				Title:       "Restart mihomo",
				Description: "Restarts the process with its current arguments and configuration.",
				Kind:        "action",
				Confirm:     true,
			},
		)
	}
	endpoints = append(endpoints,
		schemaEndpoint{
			Method:      "GET",
			Path:        "/version",
			Title:       "Version",
			Description: "Returns the running version and build metadata.",
			Kind:        "status",
		},
		schemaEndpoint{
			Method:      "DELETE",
			Path:        "/connections",
			Title:       "Close all connections",
			Description: "Closes every active connection.",
			Kind:        "action",
			Confirm:     true,
		},
	)
	return endpoints
}
