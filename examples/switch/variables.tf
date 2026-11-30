# Everything you fill in, in terraform.tfvars (copy terraform.tfvars.example).
# A VARIABLE is an input of this configuration: its type says what shape the
# value must have, and a validation block refuses a wrong value at plan time,
# before anything connects.

# ---------------------------------------------------------------------------
# Connection
# ---------------------------------------------------------------------------

variable "switch_host" {
  type        = string
  description = "The switch's address, as the jump host sees it (or as this machine sees it, without a jump host)."
}

variable "switch_port" {
  type        = number
  default     = 830
  description = "NETCONF over SSH port."
}

variable "switch_username" {
  type        = string
  description = "The switch login. The password comes from the environment variable FSNETCONF_PASSWORD."
}

variable "known_hosts_file" {
  type        = string
  default     = null
  description = "known_hosts file with the switch's (and the jump host's) host key. null: ~/.ssh/known_hosts (%USERPROFILE%\\.ssh\\known_hosts on Windows)."
}

variable "jump_host" {
  type = object({
    host             = string
    username         = string
    private_key_file = string
    port             = optional(number, 22)
  })
  default     = null
  description = "SSH jump host, or null to connect directly. The key's passphrase comes from FSNETCONF_JUMP_KEY_PASSPHRASE."
}

variable "rpc_timeout_seconds" {
  type        = number
  default     = 60
  description = "Timeout of every NETCONF request; on timeout the connection is dropped and nothing is retried."
}

variable "confirm_timeout_seconds" {
  type        = number
  default     = 120
  description = "Every change is a confirmed commit: the switch undoes it unless the provider confirms it within this time (30-600)."
}

# ---------------------------------------------------------------------------
# Protections and saving
# ---------------------------------------------------------------------------

variable "protected_interfaces" {
  type        = list(string)
  default     = []
  description = "Ports and interfaces the provider must never write, as NETCONF short names (TF0/48, Vl100, Mg0). A speed group that contains one is protected too."
}

variable "protected_vlans" {
  type        = list(number)
  default     = []
  description = "VLANs whose entry the provider must never create, rename or delete. Ports may still carry them."

  validation {
    condition     = alltrue([for id in var.protected_vlans : id >= 1 && id <= 4094 && floor(id) == id])
    error_message = "protected_vlans are VLAN ids, whole numbers 1-4094."
  }
}

variable "save_to_startup" {
  type        = bool
  default     = false
  description = "Copy running to startup after every change, so it survives a reload. false: changes live in running only."
}

variable "discover" {
  type        = bool
  default     = false
  description = "true: also read every VLAN on the switch and show it in the output switch_vlans. For filling in vlans: terraform plan -var discover=true (reads only)."
}

# ---------------------------------------------------------------------------
# The switch's configuration
# ---------------------------------------------------------------------------

variable "vlans" {
  type = map(object({
    name  = optional(string)
    adopt = optional(bool, false)
  }))
  default     = {}
  description = <<-EOT
    VLANs, keyed by VLAN id ("100"). name: 1-64 characters, different from every
    other VLAN's (the switch refuses a duplicate); null lets the switch name it.
    adopt = true for a VLAN that is ALREADY on the switch: Terraform imports it
    instead of creating it. Removing an entry deletes the VLAN (never VLAN 1),
    unless a port still uses it.
  EOT

  validation {
    condition     = alltrue([for id in keys(var.vlans) : can(regex("^[1-9][0-9]{0,3}$", id)) && try(tonumber(id) <= 4094, false)])
    error_message = "Each key of vlans is a VLAN id, 1-4094, written without leading zeros (\"100\")."
  }
}

variable "interfaces" {
  type = map(object({
    description = optional(string)
    enable      = optional(bool)
    mtu         = optional(number)
  }))
  default     = {}
  description = <<-EOT
    Port settings, keyed by NETCONF short name ("TF0/5", "Hu0/49", "Vl100").
    Only what you set is written; null leaves the switch's value alone.
    description: "" removes it. enable = false shuts the port down. mtu: 64-9216.
    Removing an entry puts back what the port had before Terraform managed it.
  EOT
}

variable "switchports" {
  type = map(object({
    mode          = string
    vlan          = number
    allowed_vlans = optional(string)
    on_destroy    = optional(string, "remove")
  }))
  default     = {}
  description = <<-EOT
    Switchport settings, keyed by NETCONF short name ("TF0/5").
    mode = "access": vlan is the port's VLAN.
    mode = "trunk": vlan is the native VLAN, allowed_vlans the trunk's VLANs
    ("10,100-110", or "all"), written together in one commit.
    on_destroy: "remove" (removing the entry returns the port to the switch's
    defaults, access in VLAN 1) or "fail" (removing the entry is refused).
  EOT

  validation {
    condition     = alltrue([for p in values(var.switchports) : contains(["access", "trunk"], p.mode)])
    error_message = "mode is \"access\" or \"trunk\"."
  }
  validation {
    condition     = alltrue([for p in values(var.switchports) : (p.mode == "trunk") == (p.allowed_vlans != null)])
    error_message = "A trunk needs allowed_vlans, and an access port must not have them."
  }
  validation {
    condition     = alltrue([for p in values(var.switchports) : contains(["remove", "fail"], p.on_destroy)])
    error_message = "on_destroy is \"remove\" or \"fail\"."
  }
}

variable "interface_speeds" {
  type        = map(string)
  default     = {}
  description = <<-EOT
    The speed of a 100G port, keyed by NETCONF short name ("Hu0/49" to
    "Hu0/56"): "40G" or "100G". A port without an entry is left as it is.
    Removing an entry returns the port to the switch's default, 100G.
    The SFP28 ports' speeds (per group of four) are not managed here.
  EOT

  validation {
    condition     = alltrue([for name in keys(var.interface_speeds) : can(regex("^Hu0/(49|5[0-6])$", name))])
    error_message = "interface_speeds is keyed by a 100G port, Hu0/49 to Hu0/56."
  }
  validation {
    condition     = alltrue([for speed in values(var.interface_speeds) : contains(["40G", "100G"], speed)])
    error_message = "A 100G port's speed is \"40G\" or \"100G\"."
  }
}

# ---------------------------------------------------------------------------
# Link aggregation (lacp.tf)
# ---------------------------------------------------------------------------

variable "aggregate_ports" {
  type = map(object({
    load_balance     = optional(string)
    min_links        = optional(number)
    min_links_action = optional(string)
    members = optional(map(object({
      mode          = string
      short_timeout = optional(bool)
      port_priority = optional(number)
      on_destroy    = optional(string, "remove")
    })), {})
  }))
  default     = {}
  description = <<-EOT
    Aggregate ports (link aggregation groups), keyed by number ("10" for Ag10,
    1-255). load_balance: src-mac, dst-mac, src-dst-mac, src-ip, dst-ip or
    src-dst-ip; null follows the switch-wide method (var.lacp). min_links:
    1-16. min_links_action: "shutdown" or null. members: the group's ports,
    keyed by NETCONF short name ("TF0/21", "Hu0/49"):
      mode          "active" or "passive" (LACP), or "static" (no LACP)
      short_timeout LACP short timeout (LACP modes only)
      port_priority LACP port priority, 0-65535 (LACP modes only)
      on_destroy    "remove" (removing the entry takes the port out of the
                    group; it then has the switch's defaults, access in VLAN
                    1 and the default MTU) or "fail" (removing it is refused)
    The group's description, shutdown and MTU go in interfaces under "Ag<N>",
    its VLANs in switchports under "Ag<N>". A member port has no switchport
    settings or MTU of its own: it must not be in switchports, nor set mtu in
    interfaces.
  EOT

  validation {
    condition     = alltrue([for n in keys(var.aggregate_ports) : can(regex("^[1-9][0-9]{0,2}$", n)) && try(tonumber(n) <= 255, false)])
    error_message = "Each key of aggregate_ports is an aggregate port number, 1-255, written without leading zeros (\"10\" for Ag10)."
  }
  validation {
    condition = alltrue([for g in values(var.aggregate_ports) :
    g.load_balance == null || contains(["src-mac", "dst-mac", "src-dst-mac", "src-ip", "dst-ip", "src-dst-ip"], coalesce(g.load_balance, "-"))])
    error_message = "load_balance is src-mac, dst-mac, src-dst-mac, src-ip, dst-ip or src-dst-ip (or null: the switch-wide method)."
  }
  validation {
    condition     = alltrue([for g in values(var.aggregate_ports) : g.min_links == null || try(g.min_links >= 1 && g.min_links <= 16 && floor(g.min_links) == g.min_links, false)])
    error_message = "min_links is a whole number, 1-16."
  }
  validation {
    condition     = alltrue([for g in values(var.aggregate_ports) : g.min_links_action == null || g.min_links_action == "shutdown"])
    error_message = "min_links_action is \"shutdown\" or null."
  }
  validation {
    condition = alltrue(flatten([for g in values(var.aggregate_ports) : [
    for port in keys(g.members) : can(regex("^(TF0/([1-9]|[1-3][0-9]|4[0-8])|Hu0/(49|5[0-6]))$", port))]]))
    error_message = "A member is a port, keyed by its NETCONF short name: TF0/1 to TF0/48 or Hu0/49 to Hu0/56."
  }
  validation {
    condition     = alltrue(flatten([for g in values(var.aggregate_ports) : [for m in values(g.members) : contains(["active", "passive", "static"], m.mode)]]))
    error_message = "A member's mode is \"active\", \"passive\" or \"static\"."
  }
  validation {
    condition = alltrue(flatten([for g in values(var.aggregate_ports) : [
    for m in values(g.members) : m.mode != "static" || (m.short_timeout == null && m.port_priority == null)]]))
    error_message = "A static member runs no LACP: it has no short_timeout or port_priority."
  }
  validation {
    condition = alltrue(flatten([for g in values(var.aggregate_ports) : [
    for m in values(g.members) : m.port_priority == null || try(m.port_priority >= 0 && m.port_priority <= 65535 && floor(m.port_priority) == m.port_priority, false)]]))
    error_message = "port_priority is a whole number, 0-65535."
  }
  validation {
    condition     = alltrue(flatten([for g in values(var.aggregate_ports) : [for m in values(g.members) : contains(["remove", "fail"], m.on_destroy)]]))
    error_message = "A member's on_destroy is \"remove\" or \"fail\"."
  }
  validation {
    condition = length(flatten([for g in values(var.aggregate_ports) : keys(g.members)])) == length(distinct(flatten([
    for g in values(var.aggregate_ports) : keys(g.members)])))
    error_message = "A port is a member of one aggregate port only."
  }
  # A member has no switchport settings or MTU of its own.
  # These two refer to other variables: Terraform 1.9.0 or newer.
  validation {
    condition     = alltrue(flatten([for g in values(var.aggregate_ports) : [for port in keys(g.members) : !contains(keys(var.switchports), port)]]))
    error_message = "A member of an aggregate port must not be in switchports: it has no switchport settings of its own (the group's, under \"Ag<N>\", apply to it)."
  }
  validation {
    condition     = alltrue(flatten([for g in values(var.aggregate_ports) : [for port in keys(g.members) : try(var.interfaces[port].mtu, null) == null]]))
    error_message = "A member of an aggregate port must not set mtu in interfaces: it has no MTU of its own (the group's, under \"Ag<N>\", applies). Its description and enable are fine."
  }
}

variable "lacp" {
  type = object({
    system_priority = optional(number)
    load_balance    = optional(string)
  })
  default     = null
  description = <<-EOT
    The switch-wide LACP settings, or null to leave them alone.
    system_priority: 0-65535 (the switch's default is 32768). load_balance:
    the method of every group without one of its own: src-mac, dst-mac,
    src-dst-mac, src-ip, dst-ip or src-dst-ip (the switch's default is
    "enhanced profile"). A setting left null is never written. Setting lacp
    back to null returns both to the switch's defaults.
  EOT

  validation {
    condition     = var.lacp == null || try(var.lacp.system_priority == null || (var.lacp.system_priority >= 0 && var.lacp.system_priority <= 65535 && floor(var.lacp.system_priority) == var.lacp.system_priority), false)
    error_message = "lacp.system_priority is a whole number, 0-65535."
  }
  validation {
    condition     = var.lacp == null || try(var.lacp.load_balance == null || contains(["src-mac", "dst-mac", "src-dst-mac", "src-ip", "dst-ip", "src-dst-ip"], var.lacp.load_balance), false)
    error_message = "lacp.load_balance is src-mac, dst-mac, src-dst-mac, src-ip, dst-ip or src-dst-ip."
  }
}
