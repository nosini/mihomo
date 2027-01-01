package executor

import (
	"strings"
	"testing"

	"github.com/metacubex/mihomo/component/process"
	"github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/tunnel"
)

func TestFailedReloadKeepsLiveRoutingGuard(t *testing.T) {
	oldMode := tunnel.FindProcessMode()
	oldPath, oldOnly, oldPolicy := process.SockOwnerMap(), process.SockOwnerOnly(), process.BPFFailurePolicy()
	t.Cleanup(func() {
		process.SetSockOwnerMap(oldPath)
		process.SetSockOwnerOnly(oldOnly)
		process.SetBPFFailurePolicy(oldPolicy)
		tunnel.SetFindProcessMode(oldMode)
	})
	missing := t.TempDir() + "/missing"
	process.SetSockOwnerMap(missing)
	process.SetSockOwnerOnly(true)
	process.SetBPFFailurePolicy("block")
	tunnel.SetFindProcessMode(process.FindProcessAlways)
	check := func(stage string) {
		t.Helper()
		if tunnel.FindProcessMode() != process.FindProcessAlways || process.SockOwnerMap() != missing ||
			!process.SockOwnerOnly() || process.BPFFailurePolicy() != "block" || !process.RoutingBlocked() {
			t.Fatalf("%s changed the live process configuration", stage)
		}
	}
	// Check the window before rollback as well as the final state. A parser
	// that temporarily disables the guard could otherwise pass this test.
	func() {
		undo := temporaryUpdateGeneral(&config.General{FindProcessMode: process.FindProcessOff, FindProcessFailure: "continue"})
		defer undo()
		check("temporary update")
	}()
	raw := config.DefaultRawConfig()
	raw.FindProcessMode = process.FindProcessOff
	raw.FindProcessFailure = "continue"
	raw.FindProcessBPFMap = ""
	// parseController runs after the temporary update.
	raw.ExternalUIName = "../outside"
	if _, err := config.ParseRawConfig(raw); err == nil || !strings.Contains(err.Error(), "external UI name is not local") {
		t.Fatalf("expected controller validation error, got %v", err)
	}
	check("failed reload")
}
