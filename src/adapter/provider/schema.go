package provider

// ProxyProviderSchema returns a proxy provider option value initialised with
// the same defaults ParseProxyProvider uses, for schema reflection.
func ProxyProviderSchema() any {
	return &proxyProviderSchema{
		HealthCheck: healthCheckSchema{
			Lazy: true,
		},
	}
}
