package listener

import (
	C "github.com/metacubex/mihomo/constant"
	IN "github.com/metacubex/mihomo/listener/inbound"
)

// TypeOption maps an inbound listener type name to the option struct its parser
// decodes, initialised with the same defaults the parser uses.
type TypeOption struct {
	Name  string
	Value any
}

// ListenerOptionTypes lists every listener type accepted by ParseListener. The
// drift test in schema_types_test.go keeps it in sync with that switch.
func ListenerOptionTypes() []TypeOption {
	return []TypeOption{
		{Name: "socks", Value: &IN.SocksOption{UDP: true}},
		{Name: "http", Value: &IN.HTTPOption{}},
		{Name: "tproxy", Value: &IN.TProxyOption{UDP: true}},
		{Name: "redir", Value: &IN.RedirOption{}},
		{Name: "mixed", Value: &IN.MixedOption{UDP: true}},
		{Name: "tunnel", Value: &IN.TunnelOption{}},
		{Name: "tun", Value: &IN.TunOption{
			Stack:     C.TunMips,
			DNSHijack: []string{"0.0.0.0:53"},
		}},
		{Name: "shadowsocks", Value: &IN.ShadowSocksOption{UDP: true}},
		{Name: "snell", Value: &IN.SnellOption{UDP: true}},
		{Name: "vmess", Value: &IN.VmessOption{}},
		{Name: "vless", Value: &IN.VlessOption{}},
		{Name: "trojan", Value: &IN.TrojanOption{}},
		{Name: "hysteria2", Value: &IN.Hysteria2Option{}},
		{Name: "hysteria2-realm", Value: IN.DefaultHysteria2RealmServerOption()},
		{Name: "tuic", Value: &IN.TuicOption{
			MaxIdleTime:           15000,
			AuthenticationTimeout: 1000,
			ALPN:                  []string{"h3"},
			MaxUdpRelayPacketSize: 1500,
			CongestionController:  "bbr",
		}},
		{Name: "shadowquic", Value: &IN.ShadowQuicOption{
			MaxIdleTime:          30000,
			ALPN:                 []string{"h3"},
			MaxDatagramFrameSize: 1400,
			CongestionController: "bbr",
			ZeroRTT:              true,
		}},
		{Name: "anytls", Value: &IN.AnyTLSOption{}},
		{Name: "mieru", Value: &IN.MieruOption{}},
		{Name: "sudoku", Value: &IN.SudokuOption{}},
		{Name: "trusttunnel", Value: &IN.TrustTunnelOption{}},
	}
}
