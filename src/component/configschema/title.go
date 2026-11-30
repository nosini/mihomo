package configschema

import "strings"

var knownAcronyms = map[string]string{
	"API":   "API",
	"ASN":   "ASN",
	"CIDR":  "CIDR",
	"DNS":   "DNS",
	"DOH":   "DoH",
	"ECH":   "ECH",
	"GEO":   "GEO",
	"GSO":   "GSO",
	"ICMP":  "ICMP",
	"IP":    "IP",
	"IPV6":  "IPv6",
	"MAC":   "MAC",
	"MPTCP": "MPTCP",
	"MTU":   "MTU",
	"NTP":   "NTP",
	"SNI":   "SNI",
	"TCP":   "TCP",
	"TFO":   "TFO",
	"TLS":   "TLS",
	"TUN":   "TUN",
	"UA":    "UA",
	"UDP":   "UDP",
	"UI":    "UI",
	"UID":   "UID",
	"URL":   "URL",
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
				tokens = append(tokens, strings.ToUpper(token[:1])+strings.ToLower(token[1:]))
			} else {
				tokens = append(tokens, strings.ToLower(token))
			}
		}
	}
	return strings.Join(tokens, " ")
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
