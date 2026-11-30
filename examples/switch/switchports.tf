# Switchport settings: access or trunk, the port's VLAN, a trunk's allowed
# VLANs. One instance per entry of var.switchports.
#
# depends_on: every VLAN of vlans.tf is created before any port is put into
# it, and a port is moved off a VLAN before that VLAN is deleted. An
# aggregate port (lacp.tf) exists before its "Ag<N>" entry here is written,
# and a port has left its group before it gets an entry here again.

resource "fsnetconf_interface_switchport" "this" {
  for_each = var.switchports

  name                = each.key
  mode                = each.value.mode
  access_vlan         = each.value.vlan
  trunk_allowed_vlans = each.value.allowed_vlans
  on_destroy          = each.value.on_destroy

  depends_on = [fsnetconf_vlan.this, fsnetconf_aggregate_port.this, fsnetconf_aggregate_port_member.this]
}

# Aggregate ports and LACP: lacp.tf. Port speed: speeds.tf.
