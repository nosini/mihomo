package config

import "testing"

func TestProcessFailurePolicy(t *testing.T) {
	for _, policy := range []string{"", "auto", "block", "continue", "typo"} {
		general, err := parseGeneral(&RawConfig{FindProcessFailure: policy})
		if policy == "typo" {
			if err == nil {
				t.Fatal("invalid routing policy accepted")
			}
		} else if err != nil || general.FindProcessFailure != policy {
			t.Fatalf("policy %q: %+v, %v", policy, general, err)
		}
	}
}
