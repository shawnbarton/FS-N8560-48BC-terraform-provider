# Port settings: description, admin state (enable) and MTU, one instance per
# entry of var.interfaces. A port cannot be created or deleted: managing one
# records what it had, and removing its entry puts that back. Settings left
# null are never written.
#
# depends_on: an aggregate port (lacp.tf) exists before its "Ag<N>" entry
# here is written, and a port has left its group before its MTU is written
# again.

resource "fsnetconf_interface" "this" {
  for_each = var.interfaces

  name        = each.key
  description = each.value.description
  enable      = each.value.enable
  mtu         = each.value.mtu

  depends_on = [fsnetconf_aggregate_port.this, fsnetconf_aggregate_port_member.this]
}
