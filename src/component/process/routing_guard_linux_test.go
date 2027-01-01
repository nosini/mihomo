package process

import "testing"

func TestRoutingGuardPolicy(t *testing.T) {
	const service = "/run/mihomo-bpf/conn_owners"
	for _, tc := range []struct {
		mode         FindProcessMode
		policy, path string
		only, want   bool
	}{
		{FindProcessOff, "block", service, true, false},
		{FindProcessStrict, "auto", DefaultSockOwnerMap, false, false},
		{FindProcessAlways, "auto", "", false, false},
		{FindProcessAlways, "auto", "/run/mihomo-bpf//conn_owners", false, true},
		{FindProcessAlways, "auto", "//run/mihomo-bpf/conn_owners", false, true},
		{FindProcessAlways, "auto", service + "/", false, false},
		{FindProcessAlways, "auto", service + "//", true, true},
		{FindProcessAlways, "block", service + "/", false, true},
		{FindProcessStrict, "auto", DefaultSockOwnerMap, true, true},
		{FindProcessStrict, "block", DefaultSockOwnerMap, false, true},
		{FindProcessAlways, "continue", service, true, false},
	} {
		if got := requiresBPF(tc.mode, tc.policy, tc.path, tc.only); got != tc.want {
			t.Errorf("%+v: required=%v", tc, got)
		}
	}
}
