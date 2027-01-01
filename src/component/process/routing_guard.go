package process

import (
	"path/filepath"
	"runtime"
	"sync/atomic"

	"github.com/metacubex/mihomo/log"
)

var (
	failurePolicy atomic.Value
	lookupOff     atomic.Bool
	requireBPF    atomic.Bool
	blocked       atomic.Bool
)

func BPFFailurePolicy() string {
	if s, _ := failurePolicy.Load().(string); s != "" {
		return s
	}
	return "auto"
}

func SetBPFFailurePolicy(policy string) { failurePolicy.Store(policy) }

func requiresBPF(mode FindProcessMode, policy, path string, only bool) bool {
	if mode == FindProcessOff || policy == "continue" {
		return false
	}
	if policy == "block" {
		return true
	}
	return runtime.GOOS == "linux" && (only || filepath.Clean(path) == "/run/mihomo-bpf/conn_owners")
}

// ConfigureRoutingGuard checks the maps before listeners start, and when
// the controller changes lookup mode. No per-connection record is required.
func ConfigureRoutingGuard(mode FindProcessMode) {
	lookupOff.Store(mode == FindProcessOff)
	requireBPF.Store(requiresBPF(mode, BPFFailurePolicy(), SockOwnerMap(), SockOwnerOnly()))
	RoutingBlocked()
}

// RoutingBlocked checks the cached publication state, including on UDP
// packets that would otherwise reuse a previously matched session.
func RoutingBlocked() bool {
	reason := ""
	if requireBPF.Load() {
		reason = mapFailure()
	}
	failed := reason != ""
	if blocked.Load() != failed && blocked.Swap(failed) != failed {
		if failed {
			log.Errorln("[Process] Blocking external traffic until BPF lookup recovers: %s", reason)
		} else {
			log.Infoln("[Process] External traffic resumed")
		}
	}
	return failed
}
