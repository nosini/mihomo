//go:build linux

package tunnel

import (
	"testing"

	"github.com/metacubex/mihomo/component/process"
	C "github.com/metacubex/mihomo/constant"
)

func withMissingMaps(t *testing.T) {
	t.Helper()
	oldMode, oldStatus := FindProcessMode(), Status()
	oldPath, oldOnly, oldPolicy := process.SockOwnerMap(), process.SockOwnerOnly(), process.BPFFailurePolicy()
	t.Cleanup(func() {
		process.SetSockOwnerMap(oldPath)
		process.SetSockOwnerOnly(oldOnly)
		process.SetBPFFailurePolicy(oldPolicy)
		SetFindProcessMode(oldMode)
		status.Store(oldStatus)
	})
	process.SetSockOwnerMap(t.TempDir() + "/missing")
	process.SetSockOwnerOnly(true)
	process.SetBPFFailurePolicy("auto")
	SetFindProcessMode(process.FindProcessStrict)
	OnRunning()
}

func TestRoutingGuardBlocksBeforeMatching(t *testing.T) {
	withMissingMaps(t)
	if isHandle(C.TUN) || !isHandle(C.INNER) {
		t.Fatal("wrong ingress state")
	}
	if h := process.LookupHealth(); !h.RoutingBlocked || !h.Required || h.BlockReason == "" {
		t.Fatalf("health: %+v", h)
	}
	for _, network := range []C.NetWork{C.TCP, C.UDP} {
		if _, _, err := resolveMetadata(&C.Metadata{Type: C.TUN, NetWork: network}); err == nil {
			t.Fatalf("%v routed with missing maps", network)
		}
	}
	SetFindProcessMode(process.FindProcessOff)
	if !isHandle(C.TUN) || process.LookupHealth().Enabled {
		t.Fatal("lookup disabled but gate still active")
	}
	process.SetBPFFailurePolicy("continue")
	SetFindProcessMode(process.FindProcessAlways)
	if !isHandle(C.TUN) || process.LookupHealth().RoutingBlocked {
		t.Fatal("continue policy blocked traffic")
	}
}

// Simulate the guard discovering a missing pin during a rule evaluation.
// A DIRECT fallback has already been selected when match returns.
type blockDuringMatch struct {
	countingRule
}

func (r *blockDuringMatch) Match(metadata *C.Metadata, helper C.RuleMatchHelper) (bool, string) {
	process.SetBPFFailurePolicy("block")
	process.ConfigureRoutingGuard(FindProcessMode())
	return r.countingRule.Match(metadata, helper)
}

func TestRoutingGuardRechecksAfterMatch(t *testing.T) {
	withMissingMaps(t)
	rule := &blockDuringMatch{}
	oldRules, oldSubRules, oldProviders := UpdateRules([]C.Rule{rule}, nil, nil)
	defer UpdateRules(oldRules, oldSubRules, oldProviders)
	oldProxies, oldProxyProviders := UpdateProxies(map[string]C.Proxy{"DIRECT": &testOutbound{}}, nil)
	defer UpdateProxies(oldProxies, oldProxyProviders)
	for _, network := range []C.NetWork{C.TCP, C.UDP} {
		process.SetBPFFailurePolicy("continue")
		process.ConfigureRoutingGuard(FindProcessMode())
		before := rule.matches.Load()
		proxy, _, err := resolveMetadata(&C.Metadata{Type: C.TUN, NetWork: network})
		if rule.matches.Load() != before+1 || err == nil || proxy != nil || !process.RoutingBlocked() {
			t.Fatalf("%v: matches %d, proxy %v, error %v", network, rule.matches.Load()-before, proxy, err)
		}
	}
}
