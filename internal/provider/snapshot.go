package provider

// The batched refresh (provider setting batch_reads).
//
// Without it, every resource's refresh and every data source opens its own
// NETCONF session: on this switch that is about 1.1 s each, so a plan over a
// hundred objects would spend minutes opening sessions. With it, the first
// refresh in a Terraform run reads every VLAN and port in one session and
// one filtered <get-config>, and the other refreshes of the run are served
// from that copy.
//
// When the copy is used, and when not:
//   - Only refreshes (Read) and data source reads use it, and only for
//     objects that are not protected. A Create, Update or Delete reads the
//     switch afresh, and the write transaction always reads inside its own
//     locked session.
//   - Any write discards it (netconf.Client.Writes changes), and so does age:
//     it is used for at most snapshotMaxAge.
//   - If the read fails, the error is kept like a copy: every refresh of the
//     run reports it, and nothing is retried (the provider never retries an
//     RPC).
//   - The copy holds every VLAN and every interface (still only the leaves
//     the provider manages, never a whole interface), and every TF and Hu
//     port in the reply must have its switchport settings; if one has none,
//     and is not a member of an aggregate port, the copy is refused with an
//     error. A VLAN that is not in the reply is reported as absent, exactly
//     as a single read would.

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/fsmodel"
	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/netconf"
)

// snapshotMaxAge is how long a copy is used. A Terraform run asks for all
// its refreshes at once, so this only bounds how stale a copy can get in a
// provider process that lives longer than one run.
const snapshotMaxAge = 30 * time.Second

// refreshSnapshot is the shared copy. Safe for concurrent use: Terraform
// refreshes resources in parallel, and the first caller reads while the
// others wait on mu.
type refreshSnapshot struct {
	mu     sync.Mutex
	taken  time.Time
	writes uint64 // client.Writes() when taken
	data   *fsmodel.Data
	err    error
	// warnings from the session open (other sessions, for example), shown
	// once: with the refresh that took the copy.
	warnings []string
}

// snapshotFilter is the one read: every VLAN's id and name, and every
// interface's description, enable, mtu and switchport settings.
func snapshotFilter() string {
	return fsmodel.FilterVLANs() + fsmodel.FilterInterfaceAll()
}

// read returns what the switch's running configuration holds for filter.
// With useSnapshot (the caller is a refresh or a data source read of objects
// in the copy) and batch_reads on, it comes from the shared copy, which
// holds at least what filter selects; otherwise from a session of its own.
// Warnings from the session open are added to diags, labelled who.
func (pd *providerData) read(ctx context.Context, who string, useSnapshot bool, filter string, diags *diag.Diagnostics) (*fsmodel.Data, error) {
	if useSnapshot && pd.snapshot != nil {
		return pd.fromSnapshot(ctx, who, diags)
	}
	var data *fsmodel.Data
	err := pd.client.Read(ctx, func(ctx context.Context, s netconf.ReadSession) error {
		// Warnings found at session open (e.g. another session is open and
		// on_other_sessions = "warn") must reach Terraform's output, not only
		// the log.
		addWarnings(diags, who, s.Info().Warnings)
		var err error
		data, _, err = s.GetConfig(ctx, netconf.Running, filter)
		return err
	})
	return data, err
}

// fromSnapshot returns the shared copy, taking it if needed.
func (pd *providerData) fromSnapshot(ctx context.Context, who string, diags *diag.Diagnostics) (*fsmodel.Data, error) {
	sn := pd.snapshot
	sn.mu.Lock()
	defer sn.mu.Unlock()
	writes := pd.client.Writes()
	if sn.taken.IsZero() || sn.writes != writes || time.Since(sn.taken) > snapshotMaxAge {
		sn.take(ctx, pd, writes)
		addWarnings(diags, who, sn.warnings)
	} else {
		tflog.Debug(ctx, "fsnetconf read served from the batched snapshot", map[string]any{
			"for": who, "age_ms": time.Since(sn.taken).Milliseconds(),
		})
	}
	if sn.err != nil {
		return nil, fmt.Errorf("batched read (batch_reads = true): %w", sn.err)
	}
	return sn.data, nil
}

// take reads the copy. sn.mu must be held.
func (sn *refreshSnapshot) take(ctx context.Context, pd *providerData, writes uint64) {
	start := time.Now()
	sn.taken, sn.writes, sn.data, sn.err, sn.warnings = start, writes, nil, nil, nil
	var ports []string
	err := pd.client.Read(ctx, func(ctx context.Context, s netconf.ReadSession) error {
		sn.warnings = append(sn.warnings, s.Info().Warnings...)
		data, _, err := s.GetConfig(ctx, netconf.Running, snapshotFilter())
		if err != nil {
			return err
		}
		ports = physicalPorts(data)
		if len(ports) == 0 {
			return fmt.Errorf("the batched read's reply lists no TF or Hu port: the switch did not answer the combined filter as expected. " +
				"Nothing was changed. Set batch_reads = false and report this (with the debug log)")
		}
		// A member of an aggregate port has no switchport settings: ask, in
		// the same session, which of the ports without them are members.
		// Only then is there a second read.
		members, err := aggregateMembersAmong(ctx, s, data, ports)
		if err != nil {
			return err
		}
		if err := snapshotComplete(data, ports, members); err != nil {
			return err
		}
		sn.data = data
		return nil
	})
	sn.err = err
	if err != nil {
		sn.warnings = append(sn.warnings, "The batched read of every VLAN and port failed (batch_reads = true), so every "+
			"refresh in this run reports the same error; nothing is retried. To read objects one at a time instead, set batch_reads = false.")
	}
	fields := map[string]any{"ms": time.Since(start).Milliseconds(), "ports": len(ports)}
	if sn.data != nil {
		fields["vlans_found"] = len(sn.data.VLANs)
	}
	if err != nil {
		fields["error"] = err.Error()
	}
	tflog.Debug(ctx, "fsnetconf batched snapshot taken", fields)
}

// aggregateMembersAmong returns which of ports, in data without switchport
// settings, are members of an aggregate port, read in session s. Nothing is
// read when every port has its settings.
func aggregateMembersAmong(ctx context.Context, s netconf.ReadSession, data *fsmodel.Data, ports []string) (map[string]bool, error) {
	var missing []string
	for _, name := range ports {
		if i, ok := data.Interface(name); ok && i.Swport == nil {
			missing = append(missing, name)
		}
	}
	if len(missing) == 0 {
		return nil, nil
	}
	m, _, err := s.GetConfig(ctx, netconf.Running, fsmodel.FilterAggregatePorts(fsmodel.AggregateFilter{Members: missing}))
	if err != nil {
		return nil, err
	}
	members := map[string]bool{}
	for _, e := range m.AggregateMembers {
		members[e.Name] = true
	}
	return members, nil
}

// snapshotComplete checks that the reply has every port asked for, with its
// switchport settings: every port has them, except a member of an aggregate
// port (members), so a missing one means the switch did not answer the
// combined filter as a single read would.
func snapshotComplete(data *fsmodel.Data, ports []string, members map[string]bool) error {
	for _, name := range ports {
		if i, ok := data.Interface(name); !ok || (i.Swport == nil && !members[name]) {
			return fmt.Errorf("the batched read's reply has no switchport settings for %s, which every port has: "+
				"the switch did not answer the combined filter as expected. Nothing was changed. "+
				"Set batch_reads = false and report this (with the debug log)", name)
		}
	}
	return nil
}

// physicalPorts lists the TF and Hu ports in data: every one has switchport
// settings, unless it is a member of an aggregate port (SVIs, Mg0 and Nu0
// have none).
func physicalPorts(data *fsmodel.Data) []string {
	var out []string
	for _, i := range data.SortedInterfaces() {
		if strings.HasPrefix(i.Name, "TF") || strings.HasPrefix(i.Name, "Hu") {
			out = append(out, i.Name)
		}
	}
	return out
}

// inSnapshotPort reports whether name is served from the copy. Every
// interface is in the copy, but a protected one is still read on its own
// (CheckInterface refuses it), which costs a session, not correctness.
func (pd *providerData) inSnapshotPort(name string) bool {
	return pd.policy.CheckInterface(name) == nil
}

// inSnapshotVLAN reports whether VLAN id is served from the copy: any VLAN
// that is not protected (a protected one is read on its own).
func (pd *providerData) inSnapshotVLAN(id int) bool {
	return pd.policy.CheckVLAN(id) == nil
}
