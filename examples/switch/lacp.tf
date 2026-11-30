# Link aggregation: aggregate ports (groups), their member ports, and the
# switch-wide LACP settings, from var.aggregate_ports and var.lacp.
#
# A group is also the interface Ag<N>: its description, shutdown and MTU go
# in var.interfaces under "Ag<N>", its VLANs in var.switchports under
# "Ag<N>", like a port's. interfaces.tf and switchports.tf depend on the
# resources here, so a group exists before its settings are written, and a
# port leaves its group before it gets settings of its own again.
#
# A port joining a group loses its own switchport settings and MTU; leaving
# gives it the switch's defaults, access in VLAN 1 and the default MTU. So a
# member port is never in var.switchports, and never sets mtu in
# var.interfaces (variables.tf refuses both).
#
# The switch also shuts a port down as it leaves a group. Removing a member
# therefore takes up to three commits: its
# short timeout and port priority set back to their defaults if they differ,
# then the port out of the group, then the port brought back up if it was up
# before. A port's own enable in var.interfaces is written after that, in the
# same apply (interfaces.tf depends on the members), so the configured value
# wins.

locals {
  # Every member port with its group's number:
  # { "TF0/21" = { group = "10", mode = "active", ... }, ... }
  aggregate_members = merge([
    for group, ap in var.aggregate_ports : {
      for port, m in ap.members : port => merge(m, { group = group })
    }
  ]...)
}

resource "fsnetconf_aggregate_port" "this" {
  for_each = var.aggregate_ports

  number           = tonumber(each.key)
  load_balance     = each.value.load_balance
  min_links        = each.value.min_links
  min_links_action = each.value.min_links_action
}

resource "fsnetconf_aggregate_port_member" "this" {
  for_each = local.aggregate_members

  name = each.key
  # From the group's resource, so that Terraform creates the group before
  # its members and removes the members before the group.
  aggregate_port = fsnetconf_aggregate_port.this[each.value.group].number
  mode           = each.value.mode
  short_timeout  = each.value.short_timeout
  port_priority  = each.value.port_priority
  on_destroy     = each.value.on_destroy
}

# The switch-wide settings: one resource, or none when var.lacp is null.
# Removing var.lacp returns them to the switch's defaults (system priority
# 32768, load balancing "enhanced profile").
resource "fsnetconf_lacp" "this" {
  count = var.lacp == null ? 0 : 1

  system_priority = var.lacp.system_priority
  load_balance    = var.lacp.load_balance
}
