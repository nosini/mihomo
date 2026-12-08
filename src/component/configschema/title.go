package configschema

import "strings"

var knownAcronyms = map[string]string{
	"ALPN":  "ALPN",
	"API":   "API",
	"ASN":   "ASN",
	"BPF":   "BPF",
	"CIDR":  "CIDR",
	"DNS":   "DNS",
	"DOH":   "DoH",
	"DSCP":  "DSCP",
	"ECH":   "ECH",
	"GEO":   "GEO",
	"GSO":   "GSO",
	"HTTP":  "HTTP",
	"HTTPS": "HTTPS",
	"ICMP":  "ICMP",
	"ID":    "ID",
	"IP":    "IP",
	"IPV4":  "IPv4",
	"IPV6":  "IPv6",
	"LAN":   "LAN",
	"MAC":   "MAC",
	"MPTCP": "MPTCP",
	"MTU":   "MTU",
	"NAT":   "NAT",
	"NTP":   "NTP",
	"QUIC":  "QUIC",
	"SNI":   "SNI",
	"TCP":   "TCP",
	"TFO":   "TFO",
	"TLS":   "TLS",
	"TTL":   "TTL",
	"TUN":   "TUN",
	"UA":    "UA",
	"UDP":   "UDP",
	"UI":    "UI",
	"UID":   "UID",
	"URL":   "URL",
	"UUID":  "UUID",
}

// Title derives a sentence-case title from a config or JSON key, keeping
// known acronyms: "mixed-port" becomes "Mixed port", "ipv6-timeout" "IPv6 timeout".
func Title(key string) string {
	key = strings.ReplaceAll(key, "_", "-")
	key = strings.ReplaceAll(key, ".", " ")

	var tokens []string
	for _, part := range strings.FieldsFunc(key, func(r rune) bool {
		return r == '-' || r == ' ' || r == '\t'
	}) {
		if acronym, ok := knownAcronyms[strings.ToUpper(part)]; ok {
			tokens = append(tokens, acronym)
			continue
		}
		for _, token := range splitCamel(part) {
			if token == "" {
				continue
			}
			upper := strings.ToUpper(token)
			if acronym, ok := knownAcronyms[upper]; ok {
				tokens = append(tokens, acronym)
				continue
			}
			if len(tokens) == 0 {
				tokens = append(tokens, upperFirstRune(token))
			} else {
				tokens = append(tokens, strings.ToLower(token))
			}
		}
	}
	return strings.Join(tokens, " ")
}

// upperFirstRune upper-cases the first character and lower-cases the rest,
// slicing by rune so a multi-byte leading character stays intact.
func upperFirstRune(value string) string {
	runes := []rune(value)
	return strings.ToUpper(string(runes[0])) + strings.ToLower(string(runes[1:]))
}

func splitCamel(value string) []string {
	if value == "" {
		return nil
	}
	var parts []string
	start := 0
	runes := []rune(value)
	for i := 1; i < len(runes); i++ {
		if isUpper(runes[i]) && (!isUpper(runes[i-1]) || (i+1 < len(runes) && !isUpper(runes[i+1]))) {
			parts = append(parts, string(runes[start:i]))
			start = i
		}
	}
	parts = append(parts, string(runes[start:]))
	return parts
}

func isUpper(r rune) bool {
	return r >= 'A' && r <= 'Z'
}
