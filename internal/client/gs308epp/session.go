package gs308epp

import (
	"context"
	"crypto/md5" //nolint:gosec // Device protocol requires MD5.
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/lucavb/terraform-provider-netgear-plus/internal/cfg"
	"github.com/lucavb/terraform-provider-netgear-plus/internal/model"
)

const (
	defaultTimeout             = 15 * time.Second
	portCount                  = 8
	maxConsecutiveAuthFailures = 3
	endpointLoginCGI           = "/login.cgi"
	endpointLogoutCGI          = "/logout.cgi"
	endpointDashboardCGI       = "/dashboard.cgi"
	endpointPortStatusCGI      = "/port_status.cgi"
	endpointPoEPortConfigCGI   = "/PoEPortConfig.cgi"
	endpointVLANCGI            = "/vlan.cgi"
	endpoint8021QAdvancedCGI   = "/8021qAdvanced.cgi"
	endpointPortPVIDCGI        = "/portPVID.cgi"
)

var (
	errAuthenticationFailed = errors.New("authentication failed")
	errSwitchLocked         = errors.New("switch temporarily locked")
	errAuthFailureLimit     = errors.New("consecutive login failure limit reached")
	requestPacers           sync.Map
)

type requestPacer struct {
	mu          sync.Mutex
	lastRequest time.Time
}

// Driver implements the GS308EPP HTTP/CGI management surface.
type Driver struct {
	baseURL        *url.URL
	httpClient     *http.Client
	password       string
	host           string
	sid            string
	hash           string
	requestSpacing time.Duration

	authMu                  sync.Mutex
	consecutiveAuthFailures int
}

// New constructs a GS308EPP driver.
func New(host, password string, timeoutSeconds int64, requestSpacing time.Duration) (*Driver, error) {
	normalizedHost := strings.TrimSpace(host)
	if normalizedHost == "" {
		return nil, fmt.Errorf("host must not be empty")
	}

	if !strings.HasPrefix(normalizedHost, "http://") && !strings.HasPrefix(normalizedHost, "https://") {
		normalizedHost = "http://" + normalizedHost
	}

	baseURL, err := url.Parse(normalizedHost)
	if err != nil {
		return nil, fmt.Errorf("parse host: %w", err)
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, fmt.Errorf("create cookie jar: %w", err)
	}

	timeout := defaultTimeout
	if timeoutSeconds > 0 {
		timeout = time.Duration(timeoutSeconds) * time.Second
	}

	return &Driver{
		baseURL: baseURL,
		httpClient: &http.Client{
			Jar:     jar,
			Timeout: timeout,
		},
		password:       password,
		host:           baseURL.Host,
		requestSpacing: requestSpacing,
	}, nil
}

// Login authenticates with /login.cgi and caches the session hash.
func (d *Driver) Login(ctx context.Context) error {
	if err := d.guardAuthFailureLimit(); err != nil {
		return err
	}

	loginPage, err := d.get(ctx, endpointLoginCGI)
	if err != nil {
		return fmt.Errorf("load login page: %w", err)
	}

	randVal, err := parseLoginRand(loginPage)
	if err != nil {
		return fmt.Errorf("parse login rand: %w", err)
	}

	form := url.Values{}
	form.Set("password", passwordKDF(d.password, randVal))

	body, err := d.postForm(ctx, endpointLoginCGI, form, endpointLoginCGI)
	if err != nil {
		return fmt.Errorf("submit login: %w", err)
	}

	if strings.Contains(body, "Your account is temporarily locked") || strings.Contains(body, "maximum number of sessions") {
		d.recordAuthFailure()
		return errSwitchLocked
	}

	if !d.hasSessionCookie() || strings.Contains(body, "Invalid Password") || isLoginRedirect(body) {
		d.recordAuthFailure()
		return errAuthenticationFailed
	}

	d.resetAuthFailures()
	d.hash = ""

	return nil
}

// Logout terminates the current session. GS308EPP may return 404 on logout.cgi;
// errors are ignored on best-effort cleanup.
func (d *Driver) Logout(ctx context.Context) error {
	_, _ = d.postForm(ctx, endpointLogoutCGI, url.Values{}, "")
	d.sid = ""
	d.hash = ""
	return nil
}

// ReadSwitchFacts fetches identity and firmware metadata from /dashboard.cgi.
func (d *Driver) ReadSwitchFacts(ctx context.Context) (model.SwitchFacts, error) {
	body, err := d.getAuthenticated(ctx, endpointDashboardCGI)
	if err != nil {
		return model.SwitchFacts{}, fmt.Errorf("read dashboard: %w", err)
	}

	if hash, err := parseSessionHash(body); err == nil {
		d.hash = hash
	}

	facts, err := parseSwitchFacts(d.host, "gs308epp", body)
	if err != nil {
		return model.SwitchFacts{}, fmt.Errorf("parse switch facts: %w", err)
	}

	return facts, nil
}

// ReadVLANState fetches the current Advanced 802.1Q VLAN and PVID state.
func (d *Driver) ReadVLANState(ctx context.Context) (model.VLANState, error) {
	data, _, err := d.readVLANPage(ctx)
	if err != nil {
		return model.VLANState{}, err
	}
	return data.state, nil
}

func (d *Driver) readVLANPage(ctx context.Context) (vlanPageData, string, error) {
	body, err := d.getAuthenticated(ctx, endpointVLANCGI)
	if err != nil {
		return vlanPageData{}, "", fmt.Errorf("read vlan page: %w", err)
	}

	if hash, err := parseSessionHash(body); err == nil {
		d.hash = hash
	}

	data, err := parseVLANPage(body)
	if err != nil {
		return vlanPageData{}, "", err
	}

	return data, body, nil
}

// ReadConfig is unsupported on GS308EPP (FMv2 binary config is GS108Ev3-specific).
func (d *Driver) ReadConfig(_ context.Context) (*cfg.Config, error) {
	return nil, fmt.Errorf("gs308epp does not support binary config backup")
}

// RestoreConfigAndWait is unsupported on GS308EPP.
func (d *Driver) RestoreConfigAndWait(_ context.Context, _ []byte, _ time.Duration) error {
	return fmt.Errorf("gs308epp does not support binary config restore")
}

// ShouldInvalidateSession reports whether err indicates an expired session.
func (d *Driver) ShouldInvalidateSession(err error) bool {
	return errors.Is(err, errAuthenticationFailed)
}

func (d *Driver) ensureHash(ctx context.Context) (string, error) {
	if d.hash != "" {
		return d.hash, nil
	}

	body, err := d.getAuthenticated(ctx, endpointVLANCGI)
	if err != nil {
		return "", fmt.Errorf("load vlan page for hash: %w", err)
	}

	hash, err := parseSessionHash(body)
	if err != nil {
		return "", err
	}
	d.hash = hash
	return hash, nil
}

func (d *Driver) getAuthenticated(ctx context.Context, path string) (string, error) {
	if !d.hasSessionCookie() {
		if err := d.Login(ctx); err != nil {
			return "", err
		}
	}

	body, err := d.get(ctx, path)
	if err != nil {
		return "", err
	}
	if isLoginRedirect(body) {
		d.sid = ""
		d.hash = ""
		if err := d.Login(ctx); err != nil {
			return "", err
		}
		body, err = d.get(ctx, path)
		if err != nil {
			return "", err
		}
		if isLoginRedirect(body) {
			return "", errAuthenticationFailed
		}
	}
	return body, nil
}

func (d *Driver) postFormAuthenticated(ctx context.Context, path string, form url.Values) (string, error) {
	if !d.hasSessionCookie() {
		if err := d.Login(ctx); err != nil {
			return "", err
		}
	}

	body, err := d.postForm(ctx, path, form, "/index.cgi")
	if err != nil {
		return "", err
	}
	if isLoginRedirect(body) || strings.TrimSpace(body) == "CHECK HASH FAILED" {
		d.sid = ""
		d.hash = ""
		if err := d.Login(ctx); err != nil {
			return "", err
		}
		if d.hash != "" && form.Has("hash") {
			form.Set("hash", d.hash)
		}
		body, err = d.postForm(ctx, path, form, "/index.cgi")
		if err != nil {
			return "", err
		}
		if isLoginRedirect(body) || strings.TrimSpace(body) == "CHECK HASH FAILED" {
			d.hash = ""
			return "", errAuthenticationFailed
		}
	}
	return body, nil
}

func (d *Driver) get(ctx context.Context, path string) (string, error) {
	if err := d.waitForSpacing(ctx); err != nil {
		return "", err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.resolveURL(path), nil)
	if err != nil {
		return "", err
	}
	if d.sid != "" {
		req.Header.Set("Cookie", "SID="+d.sid)
	}

	resp, err := d.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	d.captureSID(resp)

	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("GET %s: unexpected status %d", path, resp.StatusCode)
	}

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func (d *Driver) postForm(ctx context.Context, path string, form url.Values, refererPath string) (string, error) {
	if err := d.waitForSpacing(ctx); err != nil {
		return "", err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.resolveURL(path), strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if refererPath != "" {
		req.Header.Set("Referer", d.resolveURL(refererPath))
	}
	if d.sid != "" {
		req.Header.Set("Cookie", "SID="+d.sid)
	}

	resp, err := d.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	d.captureSID(resp)

	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("POST %s: unexpected status %d", path, resp.StatusCode)
	}

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func (d *Driver) resolveURL(path string) string {
	return d.baseURL.ResolveReference(&url.URL{Path: path}).String()
}

// captureSID extracts the raw SID cookie value from Set-Cookie headers.
// GS308EPP generates SIDs containing characters like '\', '[', ']', and '`'
// which Go's standard net/http cookie parser/jar rejects under RFC 6265.
func (d *Driver) captureSID(resp *http.Response) {
	for _, raw := range resp.Header.Values("Set-Cookie") {
		for _, part := range strings.Split(raw, ";") {
			part = strings.TrimSpace(part)
			if strings.HasPrefix(part, "SID=") {
				val := strings.TrimPrefix(part, "SID=")
				if val != "" {
					d.sid = val
				}
				return
			}
		}
	}
}

func (d *Driver) hasSessionCookie() bool {
	if d.sid != "" {
		return true
	}
	if d.httpClient.Jar == nil {
		return false
	}
	for _, cookie := range d.httpClient.Jar.Cookies(d.baseURL) {
		if cookie.Name == "SID" && cookie.Value != "" {
			return true
		}
	}
	return false
}

func (d *Driver) waitForSpacing(ctx context.Context) error {
	if d.requestSpacing <= 0 {
		return nil
	}

	pacerAny, _ := requestPacers.LoadOrStore(d.host, &requestPacer{})
	pacer := pacerAny.(*requestPacer)

	pacer.mu.Lock()
	defer pacer.mu.Unlock()

	if !pacer.lastRequest.IsZero() {
		if wait := d.requestSpacing - time.Since(pacer.lastRequest); wait > 0 {
			timer := time.NewTimer(wait)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-timer.C:
			}
		}
	}
	pacer.lastRequest = time.Now()
	return nil
}

func (d *Driver) guardAuthFailureLimit() error {
	d.authMu.Lock()
	defer d.authMu.Unlock()
	if d.consecutiveAuthFailures >= maxConsecutiveAuthFailures {
		return errAuthFailureLimit
	}
	return nil
}

func (d *Driver) recordAuthFailure() {
	d.authMu.Lock()
	defer d.authMu.Unlock()
	d.consecutiveAuthFailures++
}

func (d *Driver) resetAuthFailures() {
	d.authMu.Lock()
	defer d.authMu.Unlock()
	d.consecutiveAuthFailures = 0
}

func isLoginRedirect(body string) bool {
	return strings.Contains(body, `top.location.href = "/login.cgi"`) ||
		strings.Contains(body, `name="login" action="/login.cgi"`)
}

func passwordKDF(password, rand string) string {
	left := password
	right := rand
	result := make([]byte, 0, len(left)+len(right))
	maxLen := len(left)
	if len(right) > maxLen {
		maxLen = len(right)
	}
	for idx := 0; idx < maxLen; idx++ {
		if idx < len(left) {
			result = append(result, left[idx])
		}
		if idx < len(right) {
			result = append(result, right[idx])
		}
	}
	sum := md5.Sum(result) //nolint:gosec // Device protocol requires MD5.
	return hex.EncodeToString(sum[:])
}
