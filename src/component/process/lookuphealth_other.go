//go:build !linux

package process

// lookupHealth reports the BPF reader as unsupported: the pinned maps are
// only read on Linux, as the other-platform stubs in sockowner_other.go are.
func lookupHealth(h *Health) {
	h.Message = "process lookup through pinned BPF maps is only available on Linux"
	if h.Required {
		h.BlockReason = mapFailure()
	}
}

func mapFailure() string { return "BPF process lookup requires Linux" }
