// Package config loads and saves the STG application config and resolves
// the per-OS directories STG uses.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"gopkg.in/yaml.v3"

	"stg/internal/model"
	"stg/internal/tunnel"
)

type Config struct {
	UI          UI       `yaml:"ui" json:"ui"`
	Browser     Browser  `yaml:"browser" json:"browser"`
	Verdict     Verdict  `yaml:"verdict" json:"verdict"`
	Limits      Limits   `yaml:"limits" json:"limits"`
	Hit         Hit      `yaml:"hit" json:"hit"`
	Security    Security `yaml:"security" json:"security"`
	EgressIPURL string   `yaml:"egress_ip_url" json:"egress_ip_url"`
	// TunnelCheck detects whether traffic is going through the SASE tunnel.
	TunnelCheck tunnel.Config `yaml:"tunnel_check" json:"tunnel_check"`
}

type UI struct {
	Theme       string `yaml:"theme" json:"theme"` // clean | retro
	Port        int    `yaml:"port" json:"port"`   // 0 = random; always bound to 127.0.0.1; falls back to random if busy
	OpenBrowser bool   `yaml:"open_browser" json:"open_browser"`
}

type Browser struct {
	Path        string `yaml:"path" json:"path"` // empty = auto-detect
	UserDataDir string `yaml:"user_data_dir" json:"user_data_dir"`
	// Size and position of the visible browser window ("width,height" and
	// "x,y"), so it can sit beside the UI.
	WindowSize     string `yaml:"window_size" json:"window_size"`
	WindowPosition string `yaml:"window_position" json:"window_position"`
}

type Verdict struct {
	SignatureFiles []string `yaml:"signature_files" json:"signature_files"`
	CustomToken    string   `yaml:"custom_token" json:"custom_token"`
	BlockPortalIPs []string `yaml:"block_portal_ips" json:"block_portal_ips"`
}

type Limits struct {
	MaxConcurrency       int            `yaml:"max_concurrency" json:"max_concurrency"`
	MaxBrowserTabs       int            `yaml:"max_browser_tabs" json:"max_browser_tabs"`
	MaxRequestsPerMinute int            `yaml:"max_requests_per_minute" json:"max_requests_per_minute"`
	MaxTotalBytes        model.ByteSize `yaml:"max_total_bytes" json:"max_total_bytes"`
}

type Hit struct {
	UserAgent string `yaml:"user_agent" json:"user_agent"`
}

type Security struct {
	SinkURL   string   `yaml:"sink_url" json:"sink_url"`
	DNSDomain string   `yaml:"dns_domain" json:"dns_domain"`
	PortScan  PortScan `yaml:"portscan" json:"portscan"`
}

type PortScan struct {
	RatePerSec int `yaml:"rate_per_sec" json:"rate_per_sec"`
	MaxPorts   int `yaml:"max_ports" json:"max_ports"`
}

// DefaultPort is the UI's usual port, giving a stable http://stg.localhost:7840/.
const DefaultPort = 7840

// Default returns the built-in configuration.
func Default() *Config {
	return &Config{
		UI:          UI{Theme: "clean", Port: DefaultPort, OpenBrowser: true},
		Browser:     Browser{UserDataDir: filepath.Join(CacheDir(), "profile"), WindowSize: "1100,800", WindowPosition: "860,40"},
		Limits:      Limits{MaxConcurrency: 8, MaxBrowserTabs: 4, MaxRequestsPerMinute: 120, MaxTotalBytes: 2 << 30},
		Security:    Security{PortScan: PortScan{RatePerSec: 20, MaxPorts: 100}},
		EgressIPURL: "https://api.ipify.org",
		TunnelCheck: tunnel.DefaultConfig(),
	}
}

// Validate normalises and checks the config.
func (c *Config) Validate() error {
	if c.UI.Theme == "" {
		c.UI.Theme = "clean"
	}
	if c.UI.Theme != "clean" && c.UI.Theme != "retro" {
		return fmt.Errorf("ui.theme must be clean or retro")
	}
	if c.UI.Port < 0 || c.UI.Port > 65535 {
		return fmt.Errorf("ui.port out of range")
	}
	if c.Limits.MaxConcurrency < 1 {
		c.Limits.MaxConcurrency = 1
	}
	if c.Limits.MaxConcurrency > 64 {
		return fmt.Errorf("limits.max_concurrency may not exceed 64")
	}
	if c.Limits.MaxBrowserTabs < 1 {
		c.Limits.MaxBrowserTabs = 1
	}
	if c.Limits.MaxBrowserTabs > 8 {
		return fmt.Errorf("limits.max_browser_tabs may not exceed 8")
	}
	if c.Security.PortScan.RatePerSec < 1 || c.Security.PortScan.RatePerSec > 100 {
		return fmt.Errorf("security.portscan.rate_per_sec must be between 1 and 100")
	}
	if c.Security.PortScan.MaxPorts < 1 || c.Security.PortScan.MaxPorts > 1024 {
		return fmt.Errorf("security.portscan.max_ports must be between 1 and 1024")
	}
	if c.Limits.MaxRequestsPerMinute < 0 {
		return fmt.Errorf("limits.max_requests_per_minute may not be negative")
	}
	if c.TunnelCheck.IntervalSeconds < 0 {
		c.TunnelCheck.IntervalSeconds = 0
	}
	if c.TunnelCheck.IntervalSeconds > 0 && c.TunnelCheck.IntervalSeconds < 10 {
		c.TunnelCheck.IntervalSeconds = 10
	}
	if c.Browser.UserDataDir == "" {
		c.Browser.UserDataDir = filepath.Join(CacheDir(), "profile")
	}
	return nil
}

// Load reads the config at path. A missing file yields the defaults.
func Load(path string) (*Config, error) {
	c := Default()
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil && err.Error() != "EOF" {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// Save writes the config to path, creating the directory if needed.
func (c *Config) Save(path string) error {
	data, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return WriteFileAtomic(path, data, 0o600)
}

// WriteFileAtomic writes via a temp file in the same directory and renames.
func WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ConfigDir is where config.yaml and user overrides live.
// STG_CONFIG_DIR overrides it.
func ConfigDir() string {
	if d := os.Getenv("STG_CONFIG_DIR"); d != "" {
		return d
	}
	if d, err := os.UserConfigDir(); err == nil {
		return filepath.Join(d, "stg")
	}
	return ".stg"
}

// DataDir is where the results database and screenshots live.
// STG_DATA_DIR overrides it.
func DataDir() string {
	if d := os.Getenv("STG_DATA_DIR"); d != "" {
		return d
	}
	switch runtime.GOOS {
	case "windows":
		if d := os.Getenv("LocalAppData"); d != "" {
			return filepath.Join(d, "stg")
		}
	case "darwin":
		if h, err := os.UserHomeDir(); err == nil {
			return filepath.Join(h, "Library", "Application Support", "stg")
		}
	default:
		if d := os.Getenv("XDG_DATA_HOME"); d != "" {
			return filepath.Join(d, "stg")
		}
		if h, err := os.UserHomeDir(); err == nil {
			return filepath.Join(h, ".local", "share", "stg")
		}
	}
	return ConfigDir()
}

// CacheDir holds the browser profile. It is always under the user's home,
// never a system temp dir: a snap-confined Chromium cannot use /tmp.
func CacheDir() string {
	if runtime.GOOS == "linux" {
		if h, err := os.UserHomeDir(); err == nil {
			return filepath.Join(h, ".cache", "stg")
		}
	}
	if d, err := os.UserCacheDir(); err == nil {
		return filepath.Join(d, "stg")
	}
	return filepath.Join(ConfigDir(), "cache")
}

func Path() string           { return filepath.Join(ConfigDir(), "config.yaml") }
func CategoriesPath() string { return filepath.Join(ConfigDir(), "categories.yaml") }
func DBPath() string         { return filepath.Join(DataDir(), "stg.db") }
func ScreenshotDir() string  { return filepath.Join(DataDir(), "screenshots") }
