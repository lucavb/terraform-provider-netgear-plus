package gs308epp

import (
	"context"
	"fmt"
	"math"
	"net/url"
	"strconv"
	"strings"

	"github.com/PuerkitoBio/goquery"
)

// PoEPortConfig holds per-port PoE settings parsed from and written to /PoEPortConfig.cgi.
type PoEPortConfig struct {
	Port           int
	Enabled        bool
	Priority       string // low, high, critical
	PowerMode      string // 802.3af, legacy, pre-802.3at, 802.3at
	PowerLimitType string // none, class, user
	PowerLimit     float64
	DetectionType  string // legacy, ieee802, 4pt_8023af_legacy
}

var (
	poePriorities = map[int]string{0: "low", 2: "high", 3: "critical"}
	poePowerModes = map[int]string{0: "802.3af", 1: "legacy", 2: "pre-802.3at", 3: "802.3at"}
	poeLimitTypes = map[int]string{0: "none", 1: "class", 2: "user"}
	poeDetectType = map[int]string{1: "legacy", 2: "ieee802", 3: "4pt_8023af_legacy"}
)

// ReadPoEConfigs reads all 8 ports' PoE configuration from /PoEPortConfig.cgi.
func (d *Driver) ReadPoEConfigs(ctx context.Context) (map[int]PoEPortConfig, error) {
	body, err := d.getAuthenticated(ctx, endpointPoEPortConfigCGI)
	if err != nil {
		return nil, fmt.Errorf("read PoEPortConfig: %w", err)
	}
	if hash, err := parseSessionHash(body); err == nil {
		d.hash = hash
	}
	return parsePoEConfigs(body)
}

// ApplyPoEConfigs updates only the ports whose PoE settings differ from live state.
func (d *Driver) ApplyPoEConfigs(ctx context.Context, desired map[int]PoEPortConfig) error {
	current, err := d.ReadPoEConfigs(ctx)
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
		if poeConfigEqual(cur, want) {
			continue
		}

		adminMode := 0
		if want.Enabled {
			adminMode = 1
		}
		prioCode, err := lookupCode(poePriorities, want.Priority, "priority")
		if err != nil {
			return fmt.Errorf("port %d: %w", port, err)
		}
		modeCode, err := lookupCode(poePowerModes, want.PowerMode, "power_mode")
		if err != nil {
			return fmt.Errorf("port %d: %w", port, err)
		}
		limitTypeCode, err := lookupCode(poeLimitTypes, want.PowerLimitType, "power_limit_type")
		if err != nil {
			return fmt.Errorf("port %d: %w", port, err)
		}
		detectCode, err := lookupCode(poeDetectType, want.DetectionType, "detection_type")
		if err != nil {
			return fmt.Errorf("port %d: %w", port, err)
		}

		form := url.Values{}
		form.Set("hash", hash)
		form.Set("ACTION", "Apply")
		form.Set("portID", strconv.Itoa(port-1))
		form.Set("ADMIN_MODE", strconv.Itoa(adminMode))
		form.Set("PORT_PRIO", strconv.Itoa(prioCode))
		form.Set("POW_MOD", strconv.Itoa(modeCode))
		form.Set("POW_LIMT_TYP", strconv.Itoa(limitTypeCode))
		if limitTypeCode == 2 {
			form.Set("POW_LIMT", strconv.FormatFloat(want.PowerLimit, 'f', 1, 64))
		}
		form.Set("DETEC_TYP", strconv.Itoa(detectCode))

		body, err := d.postFormAuthenticated(ctx, endpointPoEPortConfigCGI, form)
		if err != nil {
			return fmt.Errorf("apply port %d poe config: %w", port, err)
		}
		if err := checkCGIResponse(body); err != nil {
			return fmt.Errorf("apply port %d poe config: %w", port, err)
		}
	}

	return nil
}

func poeConfigEqual(a, b PoEPortConfig) bool {
	if a.Enabled != b.Enabled ||
		a.Priority != b.Priority ||
		a.PowerMode != b.PowerMode ||
		a.PowerLimitType != b.PowerLimitType ||
		a.DetectionType != b.DetectionType {
		return false
	}
	if a.PowerLimitType == "user" {
		return math.Abs(a.PowerLimit-b.PowerLimit) < 0.05
	}
	return true
}

func parsePoEConfigs(body string) (map[int]PoEPortConfig, error) {
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("parse PoEPortConfig html: %w", err)
	}

	configs := make(map[int]PoEPortConfig, portCount)
	var parseErr error

	doc.Find("li.poePortSettingListItem").EachWithBreak(func(_ int, li *goquery.Selection) bool {
		portStr := strings.TrimSpace(li.Find("input.port").First().AttrOr("value", ""))
		port, err := strconv.Atoi(portStr)
		if err != nil {
			parseErr = fmt.Errorf("parse poe port %q: %w", portStr, err)
			return false
		}

		adminCode, err := strconv.Atoi(strings.TrimSpace(li.Find("input.hidPortPwr").First().AttrOr("value", "")))
		if err != nil {
			parseErr = fmt.Errorf("port %d hidPortPwr: %w", port, err)
			return false
		}
		prioCode, err := strconv.Atoi(strings.TrimSpace(li.Find("input.portPrio").First().AttrOr("value", "")))
		if err != nil {
			parseErr = fmt.Errorf("port %d portPrio: %w", port, err)
			return false
		}
		modeCode, err := strconv.Atoi(strings.TrimSpace(li.Find("input.pwrMode").First().AttrOr("value", "")))
		if err != nil {
			parseErr = fmt.Errorf("port %d pwrMode: %w", port, err)
			return false
		}
		limitTypeCode, err := strconv.Atoi(strings.TrimSpace(li.Find("input.pwrLimitType").First().AttrOr("value", "")))
		if err != nil {
			parseErr = fmt.Errorf("port %d pwrLimitType: %w", port, err)
			return false
		}
		limitVal, err := strconv.ParseFloat(strings.TrimSpace(li.Find("input.pwrLimit").First().AttrOr("value", "30.0")), 64)
		if err != nil {
			parseErr = fmt.Errorf("port %d pwrLimit: %w", port, err)
			return false
		}
		detectCode, err := strconv.Atoi(strings.TrimSpace(li.Find("input.detecType").First().AttrOr("value", "")))
		if err != nil {
			parseErr = fmt.Errorf("port %d detecType: %w", port, err)
			return false
		}

		prio, ok := poePriorities[prioCode]
		if !ok {
			parseErr = fmt.Errorf("port %d unknown priority code %d", port, prioCode)
			return false
		}
		mode, ok := poePowerModes[modeCode]
		if !ok {
			parseErr = fmt.Errorf("port %d unknown power mode code %d", port, modeCode)
			return false
		}
		limitType, ok := poeLimitTypes[limitTypeCode]
		if !ok {
			parseErr = fmt.Errorf("port %d unknown power limit type code %d", port, limitTypeCode)
			return false
		}
		detect, ok := poeDetectType[detectCode]
		if !ok {
			parseErr = fmt.Errorf("port %d unknown detection type code %d", port, detectCode)
			return false
		}

		configs[port] = PoEPortConfig{
			Port:           port,
			Enabled:        adminCode == 1,
			Priority:       prio,
			PowerMode:      mode,
			PowerLimitType: limitType,
			PowerLimit:     limitVal,
			DetectionType:  detect,
		}
		return true
	})
	if parseErr != nil {
		return nil, parseErr
	}
	if len(configs) != portCount {
		return nil, fmt.Errorf("expected %d poe port configs, got %d", portCount, len(configs))
	}
	return configs, nil
}

func lookupCode(m map[int]string, val, field string) (int, error) {
	for code, name := range m {
		if name == val {
			return code, nil
		}
	}
	return 0, fmt.Errorf("unsupported %s %q", field, val)
}
