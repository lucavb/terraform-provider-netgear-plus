package gs308epp

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/PuerkitoBio/goquery"

	"github.com/lucavb/terraform-provider-netgear-plus/internal/model"
)

func parseLoginRand(body string) (string, error) {
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("parse login html: %w", err)
	}

	rand := firstValue(doc, "input#rand", "value")
	if rand == "" {
		return "", fmt.Errorf("login rand not found")
	}

	return rand, nil
}

func parseSessionHash(body string) (string, error) {
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("parse hash html: %w", err)
	}

	hash := firstValue(doc, "input#hash", "value")
	if hash == "" {
		hash = firstValue(doc, `input[name="hash"]`, "value")
	}
	if hash == "" {
		return "", fmt.Errorf("session hash not found")
	}

	return hash, nil
}

func parseSwitchFacts(host, modelName, body string) (model.SwitchFacts, error) {
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
	if err != nil {
		return model.SwitchFacts{}, fmt.Errorf("parse dashboard html: %w", err)
	}

	facts := model.SwitchFacts{
		Host:            host,
		Model:           modelName,
		SwitchName:      firstValue(doc, "input#switchName", "value"),
		FirmwareVersion: infoCellValue(doc, "ml089", "Firmware Version"),
		MACAddress:      infoCellValue(doc, "ml678", "MAC Address"),
		SerialNumber:    infoCellValue(doc, "ml198", "Serial Number"),
	}

	if facts.SerialNumber == "" {
		return model.SwitchFacts{}, fmt.Errorf("serial number not found")
	}

	return facts, nil
}

func infoCellValue(doc *goquery.Document, labels ...string) string {
	var found string
	doc.Find("div.hid_info_cell").EachWithBreak(func(_ int, cell *goquery.Selection) bool {
		title := strings.TrimSpace(cell.Find(".hid_info_title span").First().Text())
		for _, label := range labels {
			if strings.EqualFold(title, label) {
				// The value is in the sibling div's span immediately after .hid_info_title.
				cell.ChildrenFiltered("div").EachWithBreak(func(_ int, child *goquery.Selection) bool {
					if child.HasClass("hid_info_title") {
						return true
					}
					val := strings.TrimSpace(child.Find("span").First().Text())
					if val != "" {
						found = val
						return false
					}
					return true
				})
				return false
			}
		}
		return true
	})
	return found
}

type vlanPageData struct {
	state   model.VLANState
	names   map[int]string
	vlanMod string
}

func parseVLANPage(body string) (vlanPageData, error) {
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
	if err != nil {
		return vlanPageData{}, fmt.Errorf("parse vlan html: %w", err)
	}

	vlanMod := firstValue(doc, "input#vlanMod", "value")
	if vlanMod != "" && vlanMod != "4" {
		return vlanPageData{}, fmt.Errorf("switch is not in Advanced 802.1Q VLAN mode (vlanMod=%q)", vlanMod)
	}

	vlans := make(map[int]model.Vlan)
	names := make(map[int]string)

	var parseErr error
	doc.Find("ul[bind='btns-4'] > li").EachWithBreak(func(_ int, li *goquery.Selection) bool {
		vidText := strings.TrimSpace(li.Find("span[vid-4]").First().Text())
		vid, err := strconv.Atoi(vidText)
		if err != nil {
			parseErr = fmt.Errorf("parse vlan id %q: %w", vidText, err)
			return false
		}

		vname := strings.TrimSpace(li.Find("span[vnm-4]").First().Text())
		if vname != "" {
			names[vid] = vname
		}

		memStr := strings.TrimSpace(li.Find("input[hidden-mem]").First().AttrOr("value", ""))
		if len(memStr) != portCount {
			parseErr = fmt.Errorf("vlan %d: expected membership length %d, got %d (%q)", vid, portCount, len(memStr), memStr)
			return false
		}

		ports := make(map[int]model.PortMembership, portCount)
		for idx, ch := range memStr {
			port := idx + 1
			switch ch {
			case '1':
				ports[port] = model.PortMembershipTagged
			case '2':
				ports[port] = model.PortMembershipUntagged
			case '3':
				ports[port] = model.PortMembershipIgnored
			default:
				parseErr = fmt.Errorf("vlan %d port %d: unknown membership code %q", vid, port, string(ch))
				return false
			}
		}

		vlans[vid] = model.Vlan{
			ID:    vid,
			Ports: ports,
		}
		return true
	})
	if parseErr != nil {
		return vlanPageData{}, parseErr
	}
	if len(vlans) == 0 {
		return vlanPageData{}, fmt.Errorf("no 802.1Q vlans found")
	}

	pvids := make(map[int]int, portCount)
	doc.Find("ul[bind='pvid-tab'] > li").EachWithBreak(func(_ int, li *goquery.Selection) bool {
		portText := strings.TrimSpace(li.Find("span.pot-num").First().Text())
		port, err := strconv.Atoi(portText)
		if err != nil {
			parseErr = fmt.Errorf("parse pvid port %q: %w", portText, err)
			return false
		}

		pvidStr := strings.TrimSpace(li.Find("span[pvid-str]").First().Text())
		pvid, err := parseStarredPVID(pvidStr)
		if err != nil {
			parseErr = fmt.Errorf("port %d pvid %q: %w", port, pvidStr, err)
			return false
		}
		pvids[port] = pvid
		return true
	})
	if parseErr != nil {
		return vlanPageData{}, parseErr
	}
	if len(pvids) != portCount {
		return vlanPageData{}, fmt.Errorf("expected %d port pvids, got %d", portCount, len(pvids))
	}

	return vlanPageData{
		state: model.VLANState{
			PortCount: portCount,
			VLANs:     vlans,
			PVIDs:     pvids,
		}.Normalize(),
		names:   names,
		vlanMod: vlanMod,
	}, nil
}

func parseStarredPVID(pvidStr string) (int, error) {
	for _, part := range strings.Split(pvidStr, ",") {
		part = strings.TrimSpace(part)
		if strings.HasSuffix(part, "*") {
			numStr := strings.TrimSpace(strings.TrimSuffix(part, "*"))
			vid, err := strconv.Atoi(numStr)
			if err != nil {
				return 0, err
			}
			return vid, nil
		}
	}
	return 0, fmt.Errorf("no starred PVID found")
}

func firstValue(doc *goquery.Document, selector, attr string) string {
	selection := doc.Find(selector).First()
	if selection.Length() == 0 {
		return ""
	}
	value, ok := selection.Attr(attr)
	if !ok {
		return ""
	}
	return strings.TrimSpace(value)
}
