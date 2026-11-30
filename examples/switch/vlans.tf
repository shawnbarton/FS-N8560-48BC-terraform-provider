# VLANs, one resource instance per entry of var.vlans (for_each). A VLAN is
# created with its name, renamed when the name changes, and deleted when its
# entry is removed. The provider refuses to delete VLAN 1, a protected VLAN,
# or a VLAN that a port still uses as its VLAN or names in a trunk list.

resource "fsnetconf_vlan" "this" {
  for_each = var.vlans

  id   = tonumber(each.key)
  name = each.value.name

  lifecycle {
    # Order: when a port moves to another VLAN and its old VLAN is removed in
    # the same apply, Terraform must move the port first and delete the VLAN
    # last; otherwise the provider refuses the delete (the VLAN is still in
    # use). create_before_destroy makes Terraform delete a VLAN only after
    # the resources that depend on it (switchports.tf) have been updated.
    create_before_destroy = true
  }
}

# VLANs that are already on the switch are IMPORTED: Terraform takes them over
# as they are instead of creating them (creating an existing VLAN is refused).
# An import of a VLAN that is already in state does nothing, so adopt = true
# can stay in terraform.tfvars.
import {
  for_each = { for id, v in var.vlans : id => v if v.adopt }

  to = fsnetconf_vlan.this[each.key]
  id = each.key
}
