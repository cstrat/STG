// Package tunnel checks whether this machine's traffic is currently going
// through the SASE service, by asking a vendor endpoint that knows.
//
// For FortiSASE that is https://speed.fortisase.com/ip_info, which returns
// JSON whose "sase_pop" field names the point of presence when the request
// arrived through the tunnel and is null otherwise. Other vendors can be
// configured with a different URL and field names.
package tunnel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// States.
const (
	Up      = "up"
	Down    = "down"
	Unknown = "unknown" // the check itself failed
)

// Config says how to check. An empty URL disables the check.
type Config struct {
	URL      string `yaml:"url" json:"url"`
	PoPField string `yaml:"pop_field" json:"pop_field"` // non-null and non-empty means the tunnel is up
	IPField  string `yaml:"ip_field" json:"ip_field"`
	ISPField string `yaml:"isp_field" json:"isp_field"`
	// Interval between background checks while the UI is running, in
	// seconds. 0 disables background checks (campaign start still checks).
	IntervalSeconds int `yaml:"interval_seconds" json:"interval_seconds"`
}

// DefaultConfig is the FortiSASE check.
func DefaultConfig() Config {
	return Config{URL: "https://speed.fortisase.com/ip_info", PoPField: "sase_pop", IPField: "ip", ISPField: "as name", IntervalSeconds: 30}
}

// Status is the result of one check.
type Status struct {
	State   string    `json:"state"` // up | down | unknown | "" (check disabled)
	PoP     string    `json:"pop,omitempty"`
	IP      string    `json:"ip,omitempty"`
	ISP     string    `json:"isp,omitempty"`
	Error   string    `json:"error,omitempty"`
	Checked time.Time `json:"checked"`
}

// Label is a short human description, e.g. "up (SYD-F3)".
func (s Status) Label() string {
	switch {
	case s.State == "":
		return ""
	case s.State == Up && s.PoP != "":
		return "up (" + s.PoP + ")"
	}
	return s.State
}

func str(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(t)
	case bool:
		if t {
			return "true"
		}
		return ""
	}
	return strings.TrimSpace(fmt.Sprint(v))
}

// Check performs one check. It never returns an error: failures are
// reported as State Unknown with Error set.
func Check(ctx context.Context, cfg Config) Status {
	st := Status{Checked: time.Now()}
	if cfg.URL == "" || cfg.PoPField == "" {
		return st
	}
	st.State = Unknown
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.URL, nil)
	if err != nil {
		st.Error = err.Error()
		return st
	}
	req.Header.Set("User-Agent", "stg")
	req.Header.Set("Accept", "application/json")
	tr := &http.Transport{Proxy: http.ProxyFromEnvironment, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		st.Error = err.Error()
		return st
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		st.Error = "status " + resp.Status
		return st
	}
	var data map[string]any
	if err := json.Unmarshal(body, &data); err != nil {
		st.Error = "unexpected response (not JSON)"
		return st
	}
	if _, present := data[cfg.PoPField]; !present {
		st.Error = fmt.Sprintf("response has no %q field", cfg.PoPField)
		return st
	}
	st.IP, st.ISP = str(data[cfg.IPField]), str(data[cfg.ISPField])
	if pop := str(data[cfg.PoPField]); pop != "" {
		st.State, st.PoP = Up, pop
	} else {
		st.State = Down
	}
	return st
}
