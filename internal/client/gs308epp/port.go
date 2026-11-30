package gs308epp

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/PuerkitoBio/goquery"
)

// PortConfig holds per-port switching settings parsed from /dashboard.cgi
// and written to /port_status.cgi.
type PortConfig struct {
	Port        int
	Name        string
	Enabled     bool
	SpeedCode   int
	FlowControl bool
	IngressRate string
	EgressRate  string
}

var rateLimitNames = []string{
	"none", "512k", "1m", "2m", "4m", "8m",
	"16m", "32m", "64m", "128m", "256m", "512m",
}

// ReadPortConfigs reads all 8 ports' configuration from /dashboard.cgi.
func (d *Driver) ReadPortConfigs(ctx context.Context) (map[int]PortConfig, error) {
	body, err := d.getAuthenticated(ctx, endpointDashboardCGI)
	if err != nil {
		return nil, fmt.Errorf("read dashboard for port config: %w", err)
	}
	if hash, err := parseSessionHash(body); err == nil {
		d.hash = hash
	}
	return parsePortConfigs(body)
}

// ApplyPortConfigs updates only the ports whose settings differ from live state.
func (d *Driver) ApplyPortConfigs(ctx context.Context, desired map[int]PortConfig) error {
	current, err := d.ReadPortConfigs(ctx)
	if err != nil {
		return err
	}

	hash, err := d.ensureHash(ctx)
	if err != nil {
		return err
	}

	for port := 1; port <= portCount; port++ {
		want, ok := desired[port]
		if !ok {
			continue
		}
		cur := current[port]
		if cur.Enabled == want.Enabled &&
			cur.FlowControl == want.FlowControl &&
			cur.IngressRate == want.IngressRate &&
			cur.EgressRate == want.EgressRate {
			continue
		}

		speedCode := 2 // Disable
		if want.Enabled {
			if cur.SpeedCode > 0 && cur.SpeedCode != 2 {
				speedCode = cur.SpeedCode
			} else {
				speedCode = 1 // Auto
			}
		}

		flowCode := 2 // OFF
		if want.FlowControl {
			flowCode = 1 // ON
		}

		inCode, err := rateLimitToCode(want.IngressRate)
		if err != nil {
			return fmt.Errorf("port %d ingress_rate: %w", port, err)
		}
		egCode, err := rateLimitToCode(want.EgressRate)
		if err != nil {
			return fmt.Errorf("port %d egress_rate: %w", port, err)
		}

		form := url.Values{}
		form.Set("hash", hash)
		form.Set(fmt.Sprintf("port%d", port), "checked")
		form.Set("SPEED", strconv.Itoa(speedCode))
		form.Set("FLOW_CONTROL", strconv.Itoa(flowCode))
		form.Set("DESCRIPTION", cur.Name)
		form.Set("IngressRate", strconv.Itoa(inCode))
		form.Set("EgressRate", strconv.Itoa(egCode))
		form.Set("priority", "0")

		body, err := d.postFormAuthenticated(ctx, endpointPortStatusCGI, form)
		if err != nil {
			return fmt.Errorf("apply port %d config: %w", port, err)
		}
		if err := checkCGIResponse(body); err != nil {
			return fmt.Errorf("apply port %d config: %w", port, err)
		}
	}

	return nil
}

func parsePortConfigs(body string) (map[int]PortConfig, error) {
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("parse dashboard port html: %w", err)
	}

	configs := make(map[int]PortConfig, portCount)
	var parseErr error

	doc.Find("ul.list_css > li.list_item").EachWithBreak(func(_ int, li *goquery.Selection) bool {
		portStr := strings.TrimSpace(li.Find("input.port").First().AttrOr("value", ""))
		port, err := strconv.Atoi(portStr)
		if err != nil {
			parseErr = fmt.Errorf("parse port number %q: %w", portStr, err)
			return false
		}

		speedCode, err := strconv.Atoi(strings.TrimSpace(li.Find("input.Speed").First().AttrOr("value", "1")))
		if err != nil {
			parseErr = fmt.Errorf("port %d speed: %w", port, err)
			return false
		}
		inCode, err := strconv.Atoi(strings.TrimSpace(li.Find("input.ingressRate").First().AttrOr("value", "1")))
		if err != nil {
			parseErr = fmt.Errorf("port %d ingressRate: %w", port, err)
			return false
		}
		egCode, err := strconv.Atoi(strings.TrimSpace(li.Find("input.egressRate").First().AttrOr("value", "1")))
		if err != nil {
			parseErr = fmt.Errorf("port %d egressRate: %w", port, err)
			return false
		}
		flowCode, err := strconv.Atoi(strings.TrimSpace(li.Find("input.flowCtr").First().AttrOr("value", "2")))
		if err != nil {
			parseErr = fmt.Errorf("port %d flowCtr: %w", port, err)
			return false
		}

		inRate, err := codeToRateLimit(inCode)
		if err != nil {
			parseErr = fmt.Errorf("port %d ingressRate: %w", port, err)
			return false
		}
		egRate, err := codeToRateLimit(egCode)
		if err != nil {
			parseErr = fmt.Errorf("port %d egressRate: %w", port, err)
			return false
		}

		configs[port] = PortConfig{
			Port:        port,
			Name:        li.Find("input.portName").First().AttrOr("value", ""),
			Enabled:     speedCode != 2,
			SpeedCode:   speedCode,
			FlowControl: flowCode == 1,
			IngressRate: inRate,
			EgressRate:  egRate,
		}
		return true
	})
	if parseErr != nil {
		return nil, parseErr
	}
	if len(configs) != portCount {
		return nil, fmt.Errorf("expected %d port configs, got %d", portCount, len(configs))
	}
	return configs, nil
}

func codeToRateLimit(code int) (string, error) {
	if code < 1 || code > len(rateLimitNames) {
		return "", fmt.Errorf("unknown rate limit code %d", code)
	}
	return rateLimitNames[code-1], nil
}

func rateLimitToCode(name string) (int, error) {
	for idx, candidate := range rateLimitNames {
		if candidate == name {
			return idx + 1, nil
		}
	}
	return 0, fmt.Errorf("unknown rate limit %q", name)
}
