package provider

// RuleProviderSchema returns a rule provider option value initialised like
// ParseRuleProvider uses, for schema reflection.
func RuleProviderSchema() any {
	return &ruleProviderSchema{}
}
