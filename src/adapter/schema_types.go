package adapter

import "github.com/metacubex/mihomo/adapter/outbound"

// TypeOption maps a proxy type name to the option struct its parser decodes.
type TypeOption struct {
	Name  string
	Value any
}

// ProxyOptionTypes lists every proxy type accepted by ParseProxy. The drift
// test in schema_types_test.go keeps it in sync with that switch.
func ProxyOptionTypes() []TypeOption {
	return []TypeOption{
		{Name: "ss", Value: outbound.ShadowSocksOption{}},
		{Name: "ssr", Value: outbound.ShadowSocksROption{}},
		{Name: "socks5", Value: outbound.Socks5Option{}},
		{Name: "http", Value: outbound.HttpOption{}},
		{Name: "vmess", Value: outbound.VmessOption{}},
		{Name: "vless", Value: outbound.VlessOption{}},
		{Name: "snell", Value: outbound.SnellOption{}},
		{Name: "trojan", Value: outbound.TrojanOption{}},
		{Name: "hysteria", Value: outbound.HysteriaOption{}},
		{Name: "hysteria2", Value: outbound.Hysteria2Option{}},
		{Name: "wireguard", Value: outbound.WireGuardOption{}},
		{Name: "tuic", Value: outbound.TuicOption{}},
		{Name: "shadowquic", Value: outbound.ShadowQuicOption{}},
		{Name: "gost-relay", Value: outbound.GostRelayOption{}},
		{Name: "direct", Value: outbound.DirectOption{}},
		{Name: "dns", Value: outbound.DnsOption{}},
		{Name: "reject", Value: outbound.RejectOption{}},
		{Name: "rematch", Value: outbound.RematchOption{}},
		{Name: "ssh", Value: outbound.SshOption{}},
		{Name: "mieru", Value: outbound.MieruOption{}},
		{Name: "anytls", Value: outbound.AnyTLSOption{}},
		{Name: "sudoku", Value: outbound.SudokuOption{}},
		{Name: "masque", Value: outbound.MasqueOption{}},
		{Name: "trusttunnel", Value: outbound.TrustTunnelOption{}},
		{Name: "openvpn", Value: outbound.OpenVPNOption{}},
		{Name: "tailscale", Value: outbound.TailscaleOption{}},
		{Name: "zerotier", Value: outbound.ZeroTierOption{}},
		{Name: "easytier", Value: outbound.EasyTierOption{}},
	}
}
