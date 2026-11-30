package outboundgroup

// TypeOption maps a proxy group type name to the option struct its parser
// decodes on top of GroupCommonOption.
type TypeOption struct {
	Name  string
	Value any
}

// ProxyGroupOptionTypes lists every proxy group type accepted by
// ParseProxyGroup, excluding relay because it only returns an error. The drift
// test in schema_types_test.go keeps it in sync with that switch.
func ProxyGroupOptionTypes() []TypeOption {
	return []TypeOption{
		{Name: "url-test", Value: URLTestOption{}},
		{Name: "select", Value: SelectorOption{}},
		{Name: "fallback", Value: FallbackOption{}},
		{Name: "load-balance", Value: LoadBalanceOption{}},
	}
}
