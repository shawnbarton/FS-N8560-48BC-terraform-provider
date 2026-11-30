# Which Terraform and which provider this configuration needs.

terraform {
  # import blocks with for_each (vlans.tf) need Terraform 1.7.0 or newer,
  # and a variable validation that refers to another variable
  # (aggregate_ports, variables.tf) 1.9.0 (Terraform's CHANGELOG, 1.9.0:
  # "Input variable validation rules can refer to other objects").
  required_version = ">= 1.9.0"

  required_providers {
    fsnetconf = {
      # This repository's provider, found through dev_overrides in the
      # Terraform CLI configuration (see README.md). No version constraint:
      # dev_overrides ignores versions.
      source = "local/fsnetconf"
    }
  }
}
