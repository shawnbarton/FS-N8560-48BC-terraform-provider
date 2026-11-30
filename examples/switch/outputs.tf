# What `terraform apply` (and `terraform output`) shows after a run.

# Read at every plan, in one NETCONF session: how the provider is set up.
data "fsnetconf_session_info" "this" {}

# Only with discover = true (`terraform plan -var discover=true`): every VLAN
# on the switch, managed or not, to help fill in var.vlans. Not read in normal
# runs: a list read during a run that adds or deletes VLANs is out of date by
# the end of it, and the next plan would show it changing.
data "fsnetconf_vlans" "switch" {
  count = var.discover ? 1 : 0
}

output "provider" {
  description = "The provider's build setting and its protections, as the provider reports them."
  value = {
    build                = data.fsnetconf_session_info.this.build
    protected_interfaces = data.fsnetconf_session_info.this.protected_interfaces
    protected_vlans      = data.fsnetconf_session_info.this.protected_vlans
    save_to_startup      = data.fsnetconf_session_info.this.save_to_startup
  }
}

output "switch_vlans" {
  description = "With discover = true: every VLAN on the switch, managed or not: id => name."
  value       = var.discover ? { for v in data.fsnetconf_vlans.switch[0].vlans : tostring(v.id) => v.name } : null
}

output "managed_vlans" {
  description = "The VLANs this configuration manages: id => name."
  value       = { for id, v in fsnetconf_vlan.this : id => v.name }
}

output "managed_switchports" {
  description = "The switchports this configuration manages, as read back from the switch."
  value = {
    for name, p in fsnetconf_interface_switchport.this : name => {
      mode          = p.mode
      vlan          = p.access_vlan
      allowed_vlans = p.trunk_allowed_vlans
    }
  }
}

output "managed_interface_speeds" {
  description = "The 100G port speeds this configuration manages, as read back from the switch."
  value       = { for name, p in fsnetconf_interface_speed.this : name => p.speed }
}

output "managed_aggregate_ports" {
  description = "The aggregate ports this configuration manages, as read back from the switch: number => settings and member ports."
  value = {
    for n, g in fsnetconf_aggregate_port.this : n => {
      name         = g.name
      load_balance = g.load_balance
      min_links    = g.min_links
      members      = { for port, m in fsnetconf_aggregate_port_member.this : port => m.mode if tostring(m.aggregate_port) == n }
    }
  }
}
