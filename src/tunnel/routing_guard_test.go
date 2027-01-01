//go:build linux

package tunnel

import (
	"github.com/metacubex/mihomo/component/process"
	C "github.com/metacubex/mihomo/constant"
	"testing"
)

func TestRoutingGuardBlocksBeforeMatching(t *testing.T) {
	oldMode, oldStatus := FindProcessMode(), Status()
	oldPath, oldOnly, oldPolicy := process.SockOwnerMap(), process.SockOwnerOnly(), process.BPFFailurePolicy()
	defer func() {
		process.SetSockOwnerMap(oldPath)
		process.SetSockOwnerOnly(oldOnly)
		process.SetBPFFailurePolicy(oldPolicy)
		SetFindProcessMode(oldMode)
		status.Store(oldStatus)
	}()
	process.SetSockOwnerMap(t.TempDir() + "/missing")
	process.SetSockOwnerOnly(true)
	process.SetBPFFailurePolicy("auto")
	SetFindProcessMode(process.FindProcessStrict)
	OnRunning()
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
