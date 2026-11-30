# The speed of the 100G ports (Hu0/49-Hu0/56), one instance per entry of
# var.interface_speeds. Each is the CLI's per-port `speed`; the switch accepts
# 40G and 100G over NETCONF. A port already at its speed is not written. A
# change takes the link down while it renegotiates, and every plan that may
# change a speed says so.
#
# Not managed here: the SFP28 ports' speeds (TF0/1-TF0/48), set per group of
# four. Current firmware's NETCONF handler refuses them in every form
# (through the candidate or straight to running, one port or the whole
# group), so set them on the CLI (`port speed-mode`). The provider's
# fsnetconf_port_speed_group resource is for firmware that accepts the write.

resource "fsnetconf_interface_speed" "this" {
  for_each = var.interface_speeds

  name  = each.key
  speed = each.value
}
