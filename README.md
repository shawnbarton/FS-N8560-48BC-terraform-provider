# Terraform provider for the FS N8560-48BC

A Terraform provider that manages an FS.com N8560-48BC switch over NETCONF: VLANs, port settings,
access and trunk ports, port speeds, and link aggregation with LACP. It talks to the switch's
NETCONF server over SSH (port 830), directly or through an SSH jump host.

This project is not affiliated with or endorsed by FS.com.

## What it manages

| Resource | What it manages |
|---|---|
| `fsnetconf_vlan` | A VLAN and its name. A VLAN still used by a port is not deleted. |
| `fsnetconf_interface` | A port's or an aggregate port's description, admin state (`enable`) and MTU. Destroying it puts back the values the port had before Terraform managed it. |
| `fsnetconf_interface_switchport` | Access or trunk mode, the access VLAN, the native VLAN and the allowed VLANs (a list, or every VLAN). Destroying it returns the port to the switch's defaults (`on_destroy`). |
| `fsnetconf_interface_speed` | The speed of a 100G port (`Hu0/49` to `Hu0/56`): 40G or 100G. |
| `fsnetconf_port_speed_group` | The speed of a group of four SFP28 ports. See [Known limits](#known-limits). |
| `fsnetconf_aggregate_port` | An aggregate port (`Ag<N>`): load balancing, minimum links and their action. |
| `fsnetconf_aggregate_port_member` | A port's membership of an aggregate port: LACP active or passive, or static; LACP short timeout and port priority. |
| `fsnetconf_lacp` | The switch-wide LACP system priority and load balancing. |

| Data source | What it reads |
|---|---|
| `fsnetconf_interface` | A port's settings and switchport configuration. |
| `fsnetconf_vlans` | The VLANs on the switch. |
| `fsnetconf_session_info` | The NETCONF session: capabilities, locks, other sessions, and the provider's protections. |

An aggregate port's own description, MTU and VLAN settings are managed like a port's, with
`fsnetconf_interface` and `fsnetconf_interface_switchport` on `Ag<N>`.

## How it changes the switch

- **Every change is one transaction**: the candidate datastore is locked, the change is written to
  it and committed with a **confirmed commit** that the switch undoes by itself unless it is
  confirmed in time. The provider reads the result back and confirms only if it reads as written;
  otherwise the commit is undone and the apply fails with what was read.
- **Protections**: ports, interfaces and VLANs listed in `protected_interfaces` and
  `protected_vlans` are never written. This is checked when Terraform plans and again on the XML
  right before it is sent.
- **Careful with the switch's NETCONF server**: every read names exactly the objects it needs,
  the provider holds at most one NETCONF session at a time, every RPC has a timeout, and nothing
  is retried automatically.
- **Saving**: with `save_to_startup = true`, running is copied to startup after each change, so
  changes survive a reload. Otherwise they live in running only.
- **Drift**: a change made outside Terraform (on the CLI, say) shows in the next plan, and an apply
  puts the configuration back. An object deleted outside Terraform is planned again.

## Requirements

- An FS N8560-48BC with NETCONF enabled (the `netconf` SSH subsystem, port 830) and a switch user
  allowed to use it. The provider relies on the NETCONF behaviour of the switch's FSOS firmware;
  check a new firmware version against a test port before relying on it.
- [Go](https://go.dev/dl/) 1.26 or later, to build the provider.
- Terraform 1.9.0 or later for the example configuration.
- Windows or Linux.

## Building

```shell
go run ./scripts/build -version 1.0.0
```

This builds `bin/terraform-provider-fsnetconf` (`.exe` on Windows), prints the version, and prints
the Terraform CLI configuration that points Terraform at it:

```hcl
provider_installation {
  dev_overrides {
    "local/fsnetconf" = "/path/to/this/repository/bin"
  }
  direct {}
}
```

Put that block in your Terraform CLI configuration: `%APPDATA%\terraform.rc` on Windows,
`~/.terraformrc` on Linux, or a file named by the `TF_CLI_CONFIG_FILE` environment variable. With
`dev_overrides` there is no `terraform init` for this provider; Terraform prints a warning naming
the folder it loads the provider from.

## Configuring the provider

```hcl
terraform {
  required_providers {
    fsnetconf = {
      source = "local/fsnetconf"
    }
  }
}

provider "fsnetconf" {
  build = "production"

  host             = "192.0.2.10"
  username         = "admin"
  known_hosts_file = "~/.ssh/known_hosts"

  jump_host = {
    host             = "jump.example.net"
    username         = "operator"
    private_key_file = "~/.ssh/id_rsa"
  }

  protected_interfaces = ["Mg0"]
  protected_vlans      = "1"
  save_to_startup      = true
}
```

Secrets come from the environment: the switch password from `FSNETCONF_PASSWORD`, the jump host
key's passphrase (if it has one) from `FSNETCONF_JUMP_KEY_PASSPHRASE`. In Windows PowerShell:

```powershell
$cred = Get-Credential -UserName admin -Message "NETCONF password"
$env:FSNETCONF_PASSWORD = $cred.GetNetworkCredential().Password
```

| Setting | Meaning | Default |
|---|---|---|
| `build` | Must be `"production"`. | (required) |
| `host`, `port` | The switch's NETCONF address and port, as seen from the jump host if there is one. Or `FSNETCONF_HOST`. | port 830 |
| `username`, `password` | The switch login. Or `FSNETCONF_USERNAME`, `FSNETCONF_PASSWORD`. | |
| `known_hosts_file` | The `known_hosts` file holding the switch's and the jump host's host keys. Host keys are always checked. | `~/.ssh/known_hosts` |
| `jump_host` | `host`, `port` (22), `username`, `private_key_file`: an SSH jump host the connection is tunnelled through. | none |
| `protected_interfaces` | Ports and interfaces never written, as NETCONF short names (`TF0/1`, `Hu0/49`, `Ag1`, `Vl1`, `Mg0`). | none |
| `protected_vlans` | VLANs whose entry is never created, renamed or deleted, e.g. `"1,10"`. Ports may still carry them. | none |
| `save_to_startup` | Copy running to startup after every change. | `false` |
| `on_other_sessions` | Another NETCONF session is open: `error` (change nothing) or `warn`. | `error` |
| `leftover_candidate_changes` | Uncommitted changes found in the candidate datastore before a write: `discard` them, or `stop`. | `discard` |
| `batch_reads` | Refresh everything in one session and one read per Terraform run. | `true` |
| `connect_timeout_seconds`, `rpc_timeout_seconds`, `confirm_timeout_seconds` | Timeouts: each SSH connection step, each NETCONF RPC, and the confirmed commit (30–600). | 15, 60, 120 |

Port names are the switch's NETCONF short names: `TF0/1` for `TFGigabitEthernet 0/1`, `Hu0/49`
for `HundredGigabitEthernet 0/49`, `Ag1` for `AggregatePort 1`, `Vl100` for `VLAN 100`, `Mg0` for
`Mgmt 0`.

`terraform-provider-fsnetconf -build-info` prints the version of a binary.

## Example configuration

[`examples/switch/`](examples/switch/) manages a whole switch from one `terraform.tfvars`: VLANs,
port settings, access and trunk ports, port speeds, aggregate ports and LACP. Its README explains
each setting and what removing an entry does.

## Known limits

- **SFP28 port speed**: the FSOS firmware the provider was built against refuses NETCONF writes
  of the SFP28 ports' speed, so `fsnetconf_port_speed_group` fails, changing nothing. It is
  included for firmware that accepts them. Set those speeds on the CLI meanwhile.
- **One confirmed commit per change**, one session at a time: a large first apply is slow.
- **A VLAN name freed and reused in one apply** (deleting VLAN 20 "servers" and creating VLAN 21
  "servers") may be refused, depending on the order Terraform picks; nothing is committed then. Do
  it in two applies.
- **Leaving an aggregate port** takes up to three commits for a member: its LACP settings set back,
  the port taken out of the group, and the port brought back up, because the switch shuts down a
  port that leaves an aggregate port.
