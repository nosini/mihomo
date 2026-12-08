package rules

// RuleType describes one value accepted by the rules list's type field.
type RuleType struct {
	Name    string
	Payload string
	Params  []string
}

// RuleTypes lists every rule type accepted by ParseRule, including the MATCH
// case that switch handles. The drift test in schema_types_test.go keeps it in
// sync with that switch.
func RuleTypes() []RuleType {
	return []RuleType{
		{Name: "DOMAIN", Payload: "exact domain name"},
		{Name: "DOMAIN-SUFFIX", Payload: "domain suffix"},
		{Name: "DOMAIN-KEYWORD", Payload: "substring of the domain"},
		{Name: "DOMAIN-REGEX", Payload: "regular expression for the domain"},
		{Name: "DOMAIN-WILDCARD", Payload: "wildcard pattern for the domain"},
		{Name: "GEOSITE", Payload: "GeoSite category name"},
		{Name: "GEOIP", Payload: "GeoIP country code or lan", Params: []string{"no-resolve", "src"}},
		{Name: "SRC-GEOIP", Payload: "GeoIP country code or lan for the source address"},
		{Name: "IP-ASN", Payload: "autonomous system number", Params: []string{"no-resolve", "src"}},
		{Name: "SRC-IP-ASN", Payload: "autonomous system number of the source address"},
		{Name: "IP-CIDR", Payload: "IPv4 or IPv6 CIDR prefix", Params: []string{"no-resolve", "src"}},
		{Name: "IP-CIDR6", Payload: "same as IP-CIDR", Params: []string{"no-resolve", "src"}},
		{Name: "SRC-IP-CIDR", Payload: "CIDR prefix matched against the source address"},
		{Name: "IP-SUFFIX", Payload: "address/N; matches when the last N bits of the address equal those of the given address", Params: []string{"no-resolve", "src"}},
		{Name: "SRC-IP-SUFFIX", Payload: "address/N; like IP-SUFFIX, for the source address"},
		{Name: "SRC-PORT", Payload: "source port or port range"},
		{Name: "DST-PORT", Payload: "destination port or port range"},
		{Name: "IN-PORT", Payload: "inbound listener port or port range"},
		{Name: "DSCP", Payload: "DSCP value or range from 0 to 63"},
		{Name: "PROCESS-NAME", Payload: "process executable name"},
		{Name: "PROCESS-PATH", Payload: "full process executable path"},
		{Name: "PROCESS-NAME-REGEX", Payload: "regular expression for the process name"},
		{Name: "PROCESS-PATH-REGEX", Payload: "regular expression for the process path"},
		{Name: "PROCESS-NAME-WILDCARD", Payload: "wildcard pattern for the process name"},
		{Name: "PROCESS-PATH-WILDCARD", Payload: "wildcard pattern for the process path"},
		{Name: "WINE-PROCESS-NAME", Payload: "Windows program name behind a Wine connection"},
		{Name: "WINE-PROCESS-PATH", Payload: "Windows program path behind a Wine connection"},
		{Name: "WINE-PROCESS-NAME-REGEX", Payload: "regular expression for the Wine program name"},
		{Name: "WINE-PROCESS-PATH-REGEX", Payload: "regular expression for the Wine program path"},
		{Name: "WINE-PROCESS-NAME-WILDCARD", Payload: "wildcard pattern for the Wine program name"},
		{Name: "WINE-PROCESS-PATH-WILDCARD", Payload: "wildcard pattern for the Wine program path"},
		{Name: "FLATPAK-APP", Payload: "Flatpak app ID that owns the connection"},
		{Name: "SYSTEMD-UNIT", Payload: "systemd service or scope that owns the connection"},
		{Name: "NETWORK", Payload: "tcp or udp"},
		{Name: "UID", Payload: "owner user ID or UID range"},
		{Name: "IN-TYPE", Payload: "inbound type, joined with / for several"},
		{Name: "IN-USER", Payload: "inbound user, joined with / for several"},
		{Name: "IN-NAME", Payload: "inbound listener name, joined with / for several"},
		{Name: "REMATCH-NAME", Payload: "rematch name, joined with / for several"},
		{Name: "SUB-RULE", Payload: "parenthesised rule whose match invokes the target sub-rules entry"},
		{Name: "AND", Payload: "parenthesised list of rules that must all match"},
		{Name: "OR", Payload: "parenthesised list of rules where one must match"},
		{Name: "NOT", Payload: "parenthesised rule that must not match"},
		{Name: "RULE-SET", Payload: "name of a rule provider", Params: []string{"no-resolve", "src"}},
		{Name: "MATCH", Payload: "matches every connection"},
	}
}
