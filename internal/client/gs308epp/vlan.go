package gs308epp

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/lucavb/terraform-provider-netgear-plus/internal/model"
)

// ApplyVLANState converges the switch's Advanced 802.1Q VLAN and PVID state
// using the shared model.Plan pipeline.
func (d *Driver) ApplyVLANState(ctx context.Context, desired model.VLANState) error {
	desired = desired.Normalize()
	if err := desired.Validate(); err != nil {
		return err
	}

	pageData, _, err := d.readVLANPage(ctx)
	if err != nil {
		return fmt.Errorf("read current vlan state: %w", err)
	}

	plan, err := model.Plan(pageData.state, desired)
	if err != nil {
		return err
	}
	if len(plan) == 0 {
		return nil
	}

	hash, err := d.ensureHash(ctx)
	if err != nil {
		return err
	}

	removed := make(map[int]bool)
	for _, op := range plan {
		if del, ok := op.(model.DeleteVLANsOp); ok {
			for _, vid := range del.VIDs {
				removed[vid] = true
			}
		}
	}

	applier := &vlanApplier{
		driver:  d,
		hash:    hash,
		vlanNum: len(pageData.state.VLANs),
		names:   pageData.names,
		added:   make(map[int]bool),
		removed: removed,
	}

	return model.Run(ctx, plan, applier)
}

type vlanApplier struct {
	driver  *Driver
	hash    string
	vlanNum int
	names   map[int]string
	added   map[int]bool
	removed map[int]bool
}

var _ model.VLANApplier = (*vlanApplier)(nil)

// AddVLAN marks vid as newly created. On GS308EPP, 8021qAdvanced.cgi
// ACTION=Add requires a non-empty hiddenMem, so the actual Add POST is issued
// on the immediately following SetMembership call.
func (a *vlanApplier) AddVLAN(_ context.Context, vid int) error {
	a.added[vid] = true
	return nil
}

// SetMembership writes the 8-port membership bitmask for vid via 8021qAdvanced.cgi.
func (a *vlanApplier) SetMembership(ctx context.Context, vid int, ports map[int]model.PortMembership) error {
	hiddenMem, err := encodeMembership(ports)
	if err != nil {
		return fmt.Errorf("encode vlan %d membership: %w", vid, err)
	}

	// GS308EPP rejects hiddenMem=33333333 ("Select at least one port.").
	// Skip the pre-clear step for VLANs scheduled for deletion in phase 5.
	if hiddenMem == "33333333" && a.removed[vid] {
		return nil
	}

	action := "Apply"
	if a.added[vid] {
		action = "Add"
		delete(a.added, vid)
		a.vlanNum++
	}

	name := a.names[vid]
	if name == "" {
		if vid == 1 {
			name = "Default"
		} else {
			name = fmt.Sprintf("VLAN%d", vid)
		}
	}

	form := url.Values{}
	form.Set("hash", a.hash)
	form.Set("ACTION", action)
	form.Set("VLAN_ID", strconv.Itoa(vid))
	form.Set("vlanNum", strconv.Itoa(a.vlanNum))
	form.Set("VLAN_NAME", name)
	form.Set("hiddenMem", hiddenMem)
	form.Set("voiceVLANID", "0")
	form.Set("voiceVlanCos", "6")

	body, err := a.driver.postFormAuthenticated(ctx, endpoint8021QAdvancedCGI, form)
	if err != nil {
		return fmt.Errorf("set vlan %d membership (%s): %w", vid, action, err)
	}
	if err := checkCGIResponse(body); err != nil {
		return fmt.Errorf("set vlan %d membership (%s): %w", vid, action, err)
	}

	return nil
}

// SetPVIDs assigns each port in ports to vid via portPVID.cgi.
func (a *vlanApplier) SetPVIDs(ctx context.Context, vid int, ports []int) error {
	for _, port := range ports {
		form := url.Values{}
		form.Set("hash", a.hash)
		form.Set("PORT", strconv.Itoa(port))
		form.Set("PVID", strconv.Itoa(vid))

		body, err := a.driver.postFormAuthenticated(ctx, endpointPortPVIDCGI, form)
		if err != nil {
			return fmt.Errorf("set port %d pvid to %d: %w", port, vid, err)
		}
		if err := checkCGIResponse(body); err != nil {
			return fmt.Errorf("set port %d pvid to %d: %w", port, vid, err)
		}
	}
	return nil
}

// DeleteVLANs deletes each vid via 8021qAdvanced.cgi ACTION=Delete.
func (a *vlanApplier) DeleteVLANs(ctx context.Context, vids []int) error {
	for _, vid := range vids {
		form := url.Values{}
		form.Set("hash", a.hash)
		form.Set("ACTION", "Delete")
		form.Set("VLAN_ID", strconv.Itoa(vid))

		body, err := a.driver.postFormAuthenticated(ctx, endpoint8021QAdvancedCGI, form)
		if err != nil {
			return fmt.Errorf("delete vlan %d: %w", vid, err)
		}
		if err := checkCGIResponse(body); err != nil {
			return fmt.Errorf("delete vlan %d: %w", vid, err)
		}
	}
	return nil
}

func encodeMembership(ports map[int]model.PortMembership) (string, error) {
	var b strings.Builder
	b.Grow(portCount)
	for port := 1; port <= portCount; port++ {
		switch ports[port] {
		case model.PortMembershipTagged:
			b.WriteByte('1')
		case model.PortMembershipUntagged:
			b.WriteByte('2')
		case model.PortMembershipIgnored, "":
			b.WriteByte('3')
		default:
			return "", fmt.Errorf("unsupported membership %q on port %d", ports[port], port)
		}
	}
	return b.String(), nil
}

func checkCGIResponse(body string) error {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" || trimmed == "SUCCESS" || strings.HasPrefix(trimmed, "<div") {
		return nil
	}
	return fmt.Errorf("unexpected switch response: %q", trimmed)
}
