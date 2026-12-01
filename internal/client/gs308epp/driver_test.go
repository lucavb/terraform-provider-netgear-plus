package gs308epp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lucavb/terraform-provider-netgear-plus/internal/model"
)

func mustReadFixture(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join("..", "..", "testfixtures", "gs308epp", name)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture %s: %v", path, err)
	}
	return string(raw)
}

func TestParseFixtures(t *testing.T) {
	loginHTML := mustReadFixture(t, "login.html")
	randVal, err := parseLoginRand(loginHTML)
	if err != nil {
		t.Fatalf("parseLoginRand() error = %v", err)
	}
	if randVal == "" {
		t.Fatal("parseLoginRand() returned empty string")
	}

	dashHTML := mustReadFixture(t, "dashboard.html")
	facts, err := parseSwitchFacts("192.0.2.10", "gs308epp", dashHTML)
	if err != nil {
		t.Fatalf("parseSwitchFacts() error = %v", err)
	}
	if facts.SwitchName != "GS308EPP" {
		t.Errorf("SwitchName = %q, want GS308EPP", facts.SwitchName)
	}
	if facts.SerialNumber != "TESTSERIAL001" {
		t.Errorf("SerialNumber = %q, want TESTSERIAL001", facts.SerialNumber)
	}
	if facts.MACAddress != "02:00:00:00:00:01" {
		t.Errorf("MACAddress = %q, want 02:00:00:00:00:01", facts.MACAddress)
	}
	if facts.FirmwareVersion != "V1.0.0.8" {
		t.Errorf("FirmwareVersion = %q, want V1.0.0.8", facts.FirmwareVersion)
	}

	vlanHTML := mustReadFixture(t, "vlan.html")
	vlanData, err := parseVLANPage(vlanHTML)
	if err != nil {
		t.Fatalf("parseVLANPage() error = %v", err)
	}
	if got, want := len(vlanData.state.VLANs), 3; got != want {
		t.Fatalf("len(VLANs) = %d, want %d", got, want)
	}
	if got := vlanData.state.VLANs[10].Ports[1]; got != model.PortMembershipTagged {
		t.Errorf("VLAN 10 port 1 = %q, want tagged", got)
	}
	if got := vlanData.state.VLANs[10].Ports[2]; got != model.PortMembershipIgnored {
		t.Errorf("VLAN 10 port 2 = %q, want ignored", got)
	}
	if got := vlanData.state.VLANs[1].Ports[2]; got != model.PortMembershipUntagged {
		t.Errorf("VLAN 1 port 2 = %q, want untagged", got)
	}
	if got := vlanData.state.PVIDs[1]; got != 1 {
		t.Errorf("PVID[1] = %d, want 1", got)
	}
}

func TestPasswordKDF(t *testing.T) {
	// md5("t1e2s3t4p5a6s7s89") == "d400e37ff1f91b4b457c0e203da9cd03"
	if got, want := passwordKDF("testpass", "123456789"), "d400e37ff1f91b4b457c0e203da9cd03"; got != want {
		t.Fatalf("passwordKDF() = %q, want %q", got, want)
	}
}

type fakeSwitch struct {
	password string
	rand     string
	sid      string
	hash     string
	actions  []string
	dashHTML string
	vlanHTML string
	poeHTML  string
}

func (f *fakeSwitch) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/login.cgi", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`<form name="login" action="/login.cgi"><input type=hidden id='rand' value='` + f.rand + `' disabled></form>`))
			return
		}
		_ = r.ParseForm()
		if r.Form.Get("password") != passwordKDF(f.password, f.rand) {
			_, _ = w.Write([]byte(`<div class='pwdErrStyle'>Invalid Password</div>`))
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "SID", Value: f.sid, Path: "/"})
		_, _ = w.Write([]byte(`<html><body>ok</body></html>`))
	})
	mux.HandleFunc("/dashboard.cgi", func(w http.ResponseWriter, r *http.Request) {
		if !f.isAuthed(r) {
			_, _ = w.Write([]byte(`<script>top.location.href = "/login.cgi";</script>`))
			return
		}
		_, _ = w.Write([]byte(f.dashHTML))
	})
	mux.HandleFunc("/vlan.cgi", func(w http.ResponseWriter, r *http.Request) {
		if !f.isAuthed(r) {
			_, _ = w.Write([]byte(`<script>top.location.href = "/login.cgi";</script>`))
			return
		}
		_, _ = w.Write([]byte(f.vlanHTML))
	})
	mux.HandleFunc("/8021qAdvanced.cgi", func(w http.ResponseWriter, r *http.Request) {
		if !f.isAuthed(r) {
			_, _ = w.Write([]byte(`<script>top.location.href = "/login.cgi";</script>`))
			return
		}
		_ = r.ParseForm()
		if r.Form.Get("hash") != f.hash {
			_, _ = w.Write([]byte("CHECK HASH FAILED"))
			return
		}
		f.actions = append(f.actions, "8021q:"+r.Form.Get("ACTION")+":"+r.Form.Get("VLAN_ID")+":"+r.Form.Get("hiddenMem"))
		_, _ = w.Write([]byte("SUCCESS"))
	})
	mux.HandleFunc("/portPVID.cgi", func(w http.ResponseWriter, r *http.Request) {
		if !f.isAuthed(r) {
			_, _ = w.Write([]byte(`<script>top.location.href = "/login.cgi";</script>`))
			return
		}
		_ = r.ParseForm()
		if r.Form.Get("hash") != f.hash {
			_, _ = w.Write([]byte("CHECK HASH FAILED"))
			return
		}
		f.actions = append(f.actions, "pvid:"+r.Form.Get("PORT")+":"+r.Form.Get("PVID"))
		_, _ = w.Write([]byte("SUCCESS"))
	})
	mux.HandleFunc("/port_status.cgi", func(w http.ResponseWriter, r *http.Request) {
		if !f.isAuthed(r) {
			_, _ = w.Write([]byte(`<script>top.location.href = "/login.cgi";</script>`))
			return
		}
		_ = r.ParseForm()
		if r.Form.Get("hash") != f.hash {
			_, _ = w.Write([]byte("CHECK HASH FAILED"))
			return
		}
		f.actions = append(f.actions, "port_status:SPEED="+r.Form.Get("SPEED")+":FLOW="+r.Form.Get("FLOW_CONTROL")+":IN="+r.Form.Get("IngressRate")+":EG="+r.Form.Get("EgressRate"))
		_, _ = w.Write([]byte("SUCCESS"))
	})
	mux.HandleFunc("/PoEPortConfig.cgi", func(w http.ResponseWriter, r *http.Request) {
		if !f.isAuthed(r) {
			_, _ = w.Write([]byte(`<script>top.location.href = "/login.cgi";</script>`))
			return
		}
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(f.poeHTML))
			return
		}
		_ = r.ParseForm()
		if r.Form.Get("hash") != f.hash {
			_, _ = w.Write([]byte("CHECK HASH FAILED"))
			return
		}
		f.actions = append(f.actions, "poe:"+r.Form.Get("portID")+":ADMIN="+r.Form.Get("ADMIN_MODE")+":PRIO="+r.Form.Get("PORT_PRIO")+":LIM="+r.Form.Get("POW_LIMT"))
		_, _ = w.Write([]byte("SUCCESS"))
	})
	return mux
}

func (f *fakeSwitch) isAuthed(r *http.Request) bool {
	c, err := r.Cookie("SID")
	return err == nil && c.Value == f.sid
}

func TestDriverLoginReadAndApply(t *testing.T) {
	dashHTML := mustReadFixture(t, "dashboard.html")
	vlanHTML := mustReadFixture(t, "vlan.html")
	// Extract the hash from the fixture so fakeSwitch validates against it.
	hash, err := parseSessionHash(vlanHTML)
	if err != nil {
		t.Fatalf("parseSessionHash() error = %v", err)
	}

	fake := &fakeSwitch{
		password: "secret",
		rand:     "123456789",
		sid:      "TESTSID",
		hash:     hash,
		dashHTML: dashHTML,
		vlanHTML: vlanHTML,
	}
	srv := httptest.NewServer(fake.handler())
	defer srv.Close()

	drv, err := New(srv.URL, "secret", 5, 0)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	ctx := context.Background()
	if err := drv.Login(ctx); err != nil {
		t.Fatalf("Login() error = %v", err)
	}

	facts, err := drv.ReadSwitchFacts(ctx)
	if err != nil {
		t.Fatalf("ReadSwitchFacts() error = %v", err)
	}
	if facts.SerialNumber != "TESTSERIAL001" {
		t.Errorf("SerialNumber = %q", facts.SerialNumber)
	}

	current, err := drv.ReadVLANState(ctx)
	if err != nil {
		t.Fatalf("ReadVLANState() error = %v", err)
	}

	// Desired: add VLAN 30 (port 1 tagged, port 5 untagged), move port 5 PVID to 30, remove VLAN 40.
	desired := current.Clone()
	delete(desired.VLANs, 40)
	desired.VLANs[30] = model.Vlan{
		ID: 30,
		Ports: map[int]model.PortMembership{
			1: model.PortMembershipTagged,
			5: model.PortMembershipUntagged,
		},
	}
	desired.PVIDs[5] = 30
	desired.VLANs[1].Ports[5] = model.PortMembershipIgnored

	if err := drv.ApplyVLANState(ctx, desired); err != nil {
		t.Fatalf("ApplyVLANState() error = %v", err)
	}

	joined := strings.Join(fake.actions, "\n")
	if !strings.Contains(joined, "8021q:Add:30:13332333") {
		t.Errorf("expected Add for VLAN 30, got:\n%s", joined)
	}
	if !strings.Contains(joined, "pvid:5:30") {
		t.Errorf("expected PVID 5->30, got:\n%s", joined)
	}
	if !strings.Contains(joined, "8021q:Delete:40:") {
		t.Errorf("expected Delete for VLAN 40, got:\n%s", joined)
	}
	if strings.Contains(joined, "33333333") {
		t.Errorf("should not send empty hiddenMem 33333333, got:\n%s", joined)
	}
}

func TestLiveReadOnly(t *testing.T) {
	host := os.Getenv("GS308EPP_LIVE_HOST")
	password := os.Getenv("GS308EPP_LIVE_PASSWORD")
	if host == "" || password == "" {
		t.Skip("set GS308EPP_LIVE_HOST and GS308EPP_LIVE_PASSWORD for live read-only test")
	}

	drv, err := New(host, password, 15, 0)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	ctx := context.Background()
	if err := drv.Login(ctx); err != nil {
		t.Fatalf("Login() error = %v", err)
	}
	defer func() { _ = drv.Logout(ctx) }()

	facts, err := drv.ReadSwitchFacts(ctx)
	if err != nil {
		t.Fatalf("ReadSwitchFacts() error = %v", err)
	}
	t.Logf("SwitchFacts: %+v", facts)

	state, err := drv.ReadVLANState(ctx)
	if err != nil {
		t.Fatalf("ReadVLANState() error = %v", err)
	}
	t.Logf("VLANState: portCount=%d vlans=%d pvids=%v", state.PortCount, len(state.VLANs), state.PVIDs)

	ports, err := drv.ReadPortConfigs(ctx)
	if err != nil {
		t.Fatalf("ReadPortConfigs() error = %v", err)
	}
	t.Logf("PortConfigs: count=%d port1=%+v", len(ports), ports[1])

	poe, err := drv.ReadPoEConfigs(ctx)
	if err != nil {
		t.Fatalf("ReadPoEConfigs() error = %v", err)
	}
	t.Logf("PoEConfigs: count=%d port1=%+v", len(poe), poe[1])
}

func TestPortAndPoEParseAndApply(t *testing.T) {
	dashHTML := mustReadFixture(t, "dashboard.html")
	poeHTML := mustReadFixture(t, "poe_port_config.html")
	hash, err := parseSessionHash(dashHTML)
	if err != nil {
		t.Fatalf("parseSessionHash() error = %v", err)
	}

	fake := &fakeSwitch{
		password: "secret",
		rand:     "123456789",
		sid:      "TESTSID",
		hash:     hash,
		dashHTML: dashHTML,
		poeHTML:  poeHTML,
	}
	srv := httptest.NewServer(fake.handler())
	defer srv.Close()

	drv, err := New(srv.URL, "secret", 5, 0)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	ctx := context.Background()

	ports, err := drv.ReadPortConfigs(ctx)
	if err != nil {
		t.Fatalf("ReadPortConfigs() error = %v", err)
	}
	if len(ports) != 8 || !ports[1].Enabled || ports[1].FlowControl || ports[1].IngressRate != "none" {
		t.Fatalf("unexpected port 1 config: %+v", ports[1])
	}

	// Modify only port 3 (flow control + 100m -> 128m).
	ports[3] = PortConfig{
		Port:        3,
		Enabled:     true,
		FlowControl: true,
		IngressRate: "128m",
		EgressRate:  "64m",
	}
	if err := drv.ApplyPortConfigs(ctx, ports); err != nil {
		t.Fatalf("ApplyPortConfigs() error = %v", err)
	}

	poe, err := drv.ReadPoEConfigs(ctx)
	if err != nil {
		t.Fatalf("ReadPoEConfigs() error = %v", err)
	}
	if len(poe) != 8 || !poe[1].Enabled || poe[1].PowerMode != "802.3at" || poe[1].PowerLimit != 30.0 {
		t.Fatalf("unexpected poe port 1 config: %+v", poe[1])
	}

	// Modify only port 5 (disable PoE, high priority, 15.4W limit).
	poe[5] = PoEPortConfig{
		Port:           5,
		Enabled:        false,
		Priority:       "high",
		PowerMode:      "802.3at",
		PowerLimitType: "user",
		PowerLimit:     15.4,
		DetectionType:  "ieee802",
	}
	if err := drv.ApplyPoEConfigs(ctx, poe); err != nil {
		t.Fatalf("ApplyPoEConfigs() error = %v", err)
	}

	joined := strings.Join(fake.actions, "\n")
	if !strings.Contains(joined, "port_status:SPEED=1:FLOW=1:IN=10:EG=9") {
		t.Errorf("expected port 3 update, got:\n%s", joined)
	}
	if !strings.Contains(joined, "poe:4:ADMIN=0:PRIO=2:LIM=15.4") {
		t.Errorf("expected poe port 5 (portID=4) update, got:\n%s", joined)
	}
}
