package provider

// The provider writes any port and VLAN its resources cover, except what the
// operator lists as protected (protected_interfaces, protected_vlans), and
// still enforces the facts about the switch (MTU 64-9216, VLAN 1 is never
// deleted, only access and trunk modes, a trunk written with its whole
// allowed list).
//
// Because nothing else limits what a configuration may change, the provider
// block must say build = "production": a configuration states that it was
// written for this provider, and one that does not is refused before
// anything connects.

import (
	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/sandbox"
)

// buildProduction is the value of the provider block's build attribute.
const buildProduction = "production"

// planPolicy is what plan-time validators check against: the facts about the
// switch, without the provider block's protections, which are known only
// after Configure (ModifyPlan checks them).
var planPolicy = func() *sandbox.Policy {
	p, err := sandbox.NewProduction(sandbox.ProductionOptions{})
	if err != nil {
		panic(err) // nothing to validate: cannot happen
	}
	return p
}()

// BuildName is the binary's build, "production", for main's -build-info
// flag.
func BuildName() string { return buildProduction }
