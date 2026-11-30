# How Terraform reaches the switch. Every value comes from terraform.tfvars
# (variables.tf); the secrets come from environment variables only:
#
#   FSNETCONF_PASSWORD             the switch password
#   FSNETCONF_JUMP_KEY_PASSPHRASE  the jump host key's passphrase, if any

provider "fsnetconf" {
  # Required: the provider refuses a block without it. It writes any port
  # and VLAN that is not protected below, and this line states that the
  # configuration was written for that.
  build = "production"

  host             = var.switch_host
  port             = var.switch_port
  username         = var.switch_username
  known_hosts_file = var.known_hosts_file
  jump_host        = var.jump_host

  rpc_timeout_seconds     = var.rpc_timeout_seconds
  confirm_timeout_seconds = var.confirm_timeout_seconds

  # Stop, changing nothing, if another NETCONF session is open on the switch
  # (for example another tool working on it): the candidate datastore is
  # shared.
  on_other_sessions = "error"

  # What the provider must never write. Nothing is protected unless it is
  # listed in terraform.tfvars.
  protected_interfaces = var.protected_interfaces
  protected_vlans      = join(",", var.protected_vlans)

  # Copy running to startup after every change, so it survives a reload.
  save_to_startup = var.save_to_startup
}
