# Configuration for an FS N8560 switch

A Terraform configuration for managing an FS N8560 switch with this provider. You fill in
**one file**, `terraform.tfvars`; the `.tf` files turn its lists of VLANs and ports into
resources, and normally need no change.

## The files

| File | What it holds | Edit it? |
|---|---|---|
| `terraform.tfvars.example` | everything you fill in, with examples; copy it to `terraform.tfvars` | **the copy, yes** |
| `variables.tf` | the shape of each value, with checks that refuse a wrong one at plan time | no |
| `providers.tf` | the connection, the protections and `save_to_startup`, all from variables | no |
| `vlans.tf` | `fsnetconf_vlan`, one per entry of `vlans`; imports the ones marked `adopt` | no |
| `interfaces.tf` | `fsnetconf_interface`: description, shutdown, MTU, one per entry of `interfaces` | no |
| `switchports.tf` | `fsnetconf_interface_switchport`: access or trunk, one per entry of `switchports` | no |
| `speeds.tf` | `fsnetconf_interface_speed`: the speed of a 100G port, one per entry of `interface_speeds` | no |
| `lacp.tf` | `fsnetconf_aggregate_port` and `fsnetconf_aggregate_port_member`, from `aggregate_ports`; `fsnetconf_lacp`, from `lacp` | no |
| `outputs.tf` | what the provider reports about itself, and what this configuration manages | no |
| `versions.tf` | Terraform 1.9.0 or newer, and the provider `local/fsnetconf` | no |
| `backend.tf` | where state is kept: here by default; commented examples for a shared backend | maybe |

Terms: a **resource** is one thing Terraform manages (a VLAN, a port's settings); **`for_each`**
makes one resource of each entry of a map, so `vlans = { "20" = {...} }` becomes
`fsnetconf_vlan.this["20"]`; **state** (`terraform.tfstate`) is Terraform's record of what it
manages; a **plan** is the list of changes Terraform would make, and nothing changes until you
`apply` it.

## Setting it up

1. Build the provider (from the repository root):

   ```
   go run ./scripts/build
   ```

   It goes into `bin/` and prints the Terraform CLI configuration that points at it.

2. Put that `provider_installation` block in Terraform's CLI configuration file
   (`%APPDATA%\terraform.rc` on Windows, `~/.terraformrc` elsewhere, or a file named by
   `TF_CLI_CONFIG_FILE`):

   ```hcl
   provider_installation {
     dev_overrides {
       "local/fsnetconf" = "C:/path/to/the/repository/bin"
     }
     direct {}
   }
   ```

   Use forward slashes on Windows too: a backslash starts an escape in HCL. Every plan then starts
   with `Provider development overrides are in effect`.

3. The secrets, never in a file. In PowerShell:

   ```powershell
   $cred = Get-Credential -UserName "<switch login>" -Message "Switch password"
   $env:FSNETCONF_PASSWORD = $cred.GetNetworkCredential().Password
   # Only if the jump host key has a passphrase (the name field is ignored):
   $key = Get-Credential -UserName key -Message "Jump host key passphrase"
   $env:FSNETCONF_JUMP_KEY_PASSPHRASE = $key.GetNetworkCredential().Password
   ```

   In a POSIX shell: `read -rs FSNETCONF_PASSWORD && export FSNETCONF_PASSWORD`, and the same for
   `FSNETCONF_JUMP_KEY_PASSPHRASE`.

4. Copy `terraform.tfvars.example` to `terraform.tfvars` and fill in the connection and the
   protections (below). `terraform.tfvars` holds your switch's and jump host's addresses, so it is
   never committed (`.gitignore`).

5. `terraform plan`. As shipped, the switch configuration is empty, so the plan **reads only**
   and proposes no change; the output `provider` shows `build = "production"` and your
   protections. With dev_overrides, `terraform init` is not needed, unless you set a backend in
   `backend.tf`.

The provider block in `providers.tf` says `build = "production"`. Keep it: the provider refuses a
block without it, before it connects.

## Filling in `terraform.tfvars`

Fill in one section at a time, and read every plan before you apply it.

### Connection

| Variable | What it is |
|---|---|
| `switch_host` | the switch's address, as the jump host sees it (or as this machine sees it, without a jump host) |
| `switch_port` | NETCONF over SSH port; default 830 |
| `switch_username` | the switch login; the password comes from `FSNETCONF_PASSWORD` |
| `known_hosts_file` | the `known_hosts` file with the switch's (and the jump host's) host key; default `~/.ssh/known_hosts`. The host keys are always checked |
| `jump_host` | `{ host, username, private_key_file, port }` of an SSH jump host, or `null` to connect directly. The key's passphrase comes from `FSNETCONF_JUMP_KEY_PASSPHRASE` |
| `rpc_timeout_seconds` | timeout of every NETCONF request; on timeout the connection is dropped and nothing is retried. Default 60 |
| `confirm_timeout_seconds` | every change is a confirmed commit: the switch undoes it unless the provider confirms it within this time, 30-600. Default 120 |

### Protections and saving

| Variable | What it is |
|---|---|
| `protected_interfaces` | ports and interfaces the provider must never write, as NETCONF short names (`TF0/48`, `Vl100`, `Mg0`). A speed group of four SFP28 ports that contains one is protected too |
| `protected_vlans` | VLANs whose entry the provider must never create, rename or delete. Ports may still carry them (access, native or trunk VLAN) |
| `save_to_startup` | `true`: copy running to startup after every change, so it survives a reload. `false` (default): changes live in running only |
| `discover` | not in the file: `terraform plan -var discover=true` also reads every VLAN on the switch and shows it in the output `switch_vlans` |

Nothing is protected unless you list it. Protect what a mistake in this configuration must never
change, typically the path you manage the switch through: the uplink that carries it, the
management SVI, the out-of-band port (`Mg0`), and their VLANs. A protected port or VLAN is refused
at plan time, and again on the XML just before it is sent.

Interfaces are named as the switch's NETCONF server names them, not as the CLI does:
`TF0/1`-`TF0/48` (SFP28 ports), `Hu0/49`-`Hu0/56` (100G ports), `Vl<id>` (SVIs), `Mg0`, `Nu0`,
`Ag<n>` (aggregate ports). The top of `terraform.tfvars.example` has the table.

### The switch's configuration

| Variable | What it is |
|---|---|
| `vlans` | VLANs, keyed by id (`"100"`): `name` (1-64 characters, different from every other VLAN's; `null` lets the switch name it), and `adopt = true` for a VLAN that already exists |
| `interfaces` | port settings, keyed by short name: `description` (`""` removes it), `enable` (`false` shuts the port down), `mtu` (64-9216). Settings left out are never written |
| `switchports` | `mode = "access"` with `vlan`, the port's VLAN; or `mode = "trunk"` with `vlan`, the native VLAN, and `allowed_vlans` (`"10,100-110"` or `"all"`). `on_destroy`: `"remove"` (default) or `"fail"` |
| `interface_speeds` | the speed of a 100G port, `"40G"` or `"100G"`, keyed by `Hu0/49` to `Hu0/56` |
| `aggregate_ports` | link aggregation groups, keyed by number (`"10"` is `Ag10`): `load_balance`, `min_links`, `min_links_action`, and `members`, the group's ports with their `mode` (`"active"`, `"passive"` or `"static"`), `short_timeout`, `port_priority` and `on_destroy` |
| `lacp` | the switch-wide LACP settings, `system_priority` and `load_balance`, or `null` to leave them alone |

- **VLANs that already exist.** `terraform plan -var discover=true` lists every VLAN on the
  switch in the output `switch_vlans`. Add each one you want to manage with `adopt = true`:
  Terraform then **imports** it as it is instead of trying to create it, which the provider
  refuses for a VLAN that exists. Leave `adopt = true` in place afterwards; an import of a VLAN
  that is already managed does nothing.
- **New VLANs**: an entry without `adopt`. Every VLAN needs a name no other VLAN has: the switch
  refuses a duplicate at commit.
- **Ports** (`interfaces`, `switchports`): there is nothing to import. The first apply starts
  managing the port and records what it had; settings you leave out are never written. To take
  over a port without changing it, write its current values. A switchport setting that already
  has the value is not written at all.
- **Trunks**: `vlan` is the native VLAN and `allowed_vlans` the trunk's VLANs, written together
  in one commit; `"all"` carries every VLAN. A protected VLAN may be carried: protection covers a
  VLAN's entry, not its ports. List the native VLAN in `allowed_vlans` too (or use `"all"`): many
  switches drop a trunk's untagged traffic when the native VLAN is not in the allowed list, and
  the provider does not check it.
- **A port's VLAN does not need an entry in `vlans`**: `vlans` lists the VLAN entries this
  configuration creates or adopts. VLAN 1 always exists (it is never deleted), and so does any
  VLAN already on the switch; a port may use them as they are. Do not add a protected VLAN to
  `vlans`: the plan refuses to manage a protected VLAN's entry.
- **Speeds of the 100G ports**: a port already at its speed is not written, so listing a 100G
  port at `"100G"` takes it over without touching it. A change takes the link down while it
  renegotiates; every plan that may change a speed warns of it. A speed set on the CLI that the
  provider does not write (10G, say) shows in the plan as drift, with a warning, and an apply sets
  the configured speed again.
- **Link aggregation**: a group's VLANs go in `switchports` and its description in `interfaces`
  under `"Ag<N>"`, like a port's, and Terraform writes them after the group exists.
  **A member port has no switchport settings or MTU of its own**: joining a group removes them,
  and leaving gives it the switch's defaults, access in VLAN 1 and the default MTU. So a member
  must not be in `switchports`, nor set `mtu` in `interfaces`: the plan refuses both. To move a
  port into a group, take it out of `switchports` (and its `mtu` out of `interfaces`) and add it
  to the members in the same change; to take it out, the reverse. Terraform orders the writes.
  ESXi's standard virtual switch needs `mode = "static"`.

## What removing an entry does

| Entry removed from | What the apply does |
|---|---|
| `vlans` | deletes the VLAN. Refused for VLAN 1, a protected VLAN, and a VLAN a port still uses (its VLAN, or named in a trunk's list): move the ports first, or in the same apply |
| `interfaces` | puts back the description, shutdown and MTU the port had before Terraform managed it |
| `switchports` | returns the port to the switch's defaults, **access in VLAN 1**, unless its entry has `on_destroy = "fail"`, which refuses. Use `"fail"` for uplinks and anything you cannot afford to lose by a deleted line |
| `interface_speeds` | removes the port's speed setting, so it is at the switch's default, 100G, again (the link renegotiates if it was at 40G). If the switch refuses it, the apply fails and nothing changes |
| a group's `members` | takes the port out of the group, in up to three commits: its short timeout and port priority set back to the defaults if they differ; the port out of the group, which the switch shuts down and gives **access in VLAN 1** and the default MTU (its description and speed stay); the port brought back up if it was up. Refused instead with `on_destroy = "fail"`. Give it its settings in `switchports` and `interfaces` in the same change; an `enable` there wins |
| `aggregate_ports` | deletes the group and its interface `Ag<N>` (with its description and VLANs). Its members are taken out first, in the same apply; a group that still has a port Terraform does not manage (added on the CLI) is not deleted, and the apply says which port |
| `lacp` (set back to `null`) | writes the defaults back: system priority 32768, and no switch-wide method (the switch's `enhanced profile`), which every group without its own method follows |

Every plan that removes something says so, and the switchport plan warns which port goes back to
VLAN 1. To stop managing something **without changing the switch**, take it out of state first,
then remove its entry:

```powershell
terraform state rm 'fsnetconf_vlan.this["20"]'      # PowerShell 7.3 or newer, and POSIX shells
terraform state rm 'fsnetconf_vlan.this[\"20\"]'    # Windows PowerShell 5.1
```

Windows PowerShell 5.1 drops the inner double quotes unless they are escaped
(`$PSVersionTable.PSVersion` says which PowerShell you have). `state rm` changes only Terraform's
state, never the switch. A `removed` block cannot do this here: it can name only a whole resource
(all VLANs), not one instance (Terraform answers `Resource instance keys not allowed`).

## Limits

- **One change, one confirmed commit.** Every resource change is its own NETCONF transaction
  (lock, edit, confirmed commit, read-back, confirm), and the provider holds at most one session
  at a time, so a large apply takes a while: a few seconds per change, plus the save with
  `save_to_startup`.
- **A VLAN name freed and reused in one apply**: deleting VLAN 20 "servers" and creating VLAN 21
  "servers" in the same apply works only if Terraform happens to delete first, and the order is
  not fixed. If it creates first, the switch refuses the duplicate name, nothing is committed, and
  the error says so. Do it in two applies: remove the old VLAN, apply, then add the new one.
- **SFP28 port speed**: current firmware refuses to set the speed of the SFP28 ports
  (TF0/1-TF0/48) over NETCONF, in every form; set it on the CLI (`port speed-mode`). The
  `fsnetconf_port_speed_group` resource exists for firmware that accepts the write; this
  configuration does not use it.
- **Removing a member port takes up to three commits** (see the table above), each confirmed and
  read back on its own. If a later step fails after an earlier one committed, the error says
  what is committed, and the next plan shows the way back.
- **`save_to_startup` saves the whole running configuration**, including CLI changes made since
  the last save, like the CLI's own save. It saves only after an apply that writes: switching the
  setting on changes only the `provider` output, so that apply saves nothing, and the next change
  saves everything at once. With it off, a reload loses every change since the last save; the
  switch's `netconf commit auto-save` is an alternative.
- **Deleting a VLAN that has an SVI** is not checked for: the delete looks at the ports that use
  the VLAN, not at its SVI.
- **Not managed**: spanning tree, users, routing, and anything else without a resource.
- **State is local** unless you choose a backend (`backend.tf`). Back up `terraform.tfstate`.
