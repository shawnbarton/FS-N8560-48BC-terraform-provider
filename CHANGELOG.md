# Changelog

Versions follow [Semantic Versioning](https://semver.org/): a major version for changes that need
a configuration or state to change, a minor version for new optional features, a patch version
for fixes.

## v1.0.0

The first release.

- Resources: `fsnetconf_vlan`, `fsnetconf_interface`, `fsnetconf_interface_switchport`,
  `fsnetconf_interface_speed`, `fsnetconf_port_speed_group`, `fsnetconf_aggregate_port`,
  `fsnetconf_aggregate_port_member`, `fsnetconf_lacp`.
- Data sources: `fsnetconf_interface`, `fsnetconf_vlans`, `fsnetconf_session_info`.
- Every change is a confirmed commit, read back before it is confirmed; protected interfaces and
  VLANs; optional save to startup; drift shown in the next plan.
- SSH with host key checking, directly or through a jump host.
- An example configuration that manages a whole switch from one `terraform.tfvars`
  (`examples/switch/`).
