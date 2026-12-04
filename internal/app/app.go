// Package app wires config, catalog, signatures and storage together for
// both the CLI and the UI server.
package app

import (
	"fmt"
	"os"

	"stg/assets"
	"stg/internal/campaign"
	"stg/internal/catalog"
	"stg/internal/config"
	"stg/internal/model"
	"stg/internal/store"
	"stg/internal/traffic/browser"
	"stg/internal/verdict"
)

// Version is set at build time with -ldflags "-X stg/internal/app.Version=...".
var Version = "dev"

// App holds the loaded application state.
type App struct {
	Config     *config.Config
	ConfigPath string
	Catalog    *catalog.Catalog
	Engine     *verdict.Engine
	Store      *store.Store
	// BrowserPath is the detected Chrome/Chromium/Edge; empty if none, in
	// which case only hit mode is offered. BrowserErr says why.
	BrowserPath string
	BrowserErr  string
}

// DetectBrowser refreshes BrowserPath from the current config.
func (a *App) DetectBrowser() {
	p, err := browser.Detect(a.Config.Browser.Path)
	a.BrowserPath, a.BrowserErr = p, ""
	if err != nil {
		a.BrowserErr = err.Error()
	}
}

// Modes lists the traffic modes this machine can run.
func (a *App) Modes() []string {
	if a.BrowserPath == "" {
		return []string{model.ModeHit}
	}
	return []string{model.ModeHit, model.ModePreview, model.ModeCrawl, model.ModeStream}
}

// Runner builds a campaign runner from the current state.
func (a *App) Runner(emit func(campaign.Event)) *campaign.Runner {
	return &campaign.Runner{Config: a.Config, Catalog: a.Catalog, Engine: a.Engine, Store: a.Store, Emit: emit,
		BrowserPath: a.BrowserPath, ScreenshotDir: config.ScreenshotDir()}
}

// NewEngine builds the verdict engine: the embedded Fortinet signatures
// plus any extra signature files named in the config.
func NewEngine(cfg *config.Config) (*verdict.Engine, error) {
	def, err := verdict.ParseSignatures(assets.FortinetSignatures)
	if err != nil {
		return nil, fmt.Errorf("embedded signatures: %w", err)
	}
	files := []*verdict.SignatureFile{def}
	for _, p := range cfg.Verdict.SignatureFiles {
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		f, err := verdict.ParseSignatures(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		files = append(files, f)
	}
	return verdict.NewEngine(verdict.Options{
		CustomToken:    cfg.Verdict.CustomToken,
		BlockPortalIPs: cfg.Verdict.BlockPortalIPs,
	}, files...)
}

// Load reads config and categories, builds the engine and opens the store.
// Empty paths select the per-user defaults.
func Load(configPath, dbPath string) (*App, error) {
	if configPath == "" {
		configPath = config.Path()
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		return nil, err
	}
	cat, err := catalog.Load(config.CategoriesPath())
	if err != nil {
		return nil, err
	}
	eng, err := NewEngine(cfg)
	if err != nil {
		return nil, err
	}
	if dbPath == "" {
		dbPath = config.DBPath()
	}
	st, err := store.Open(dbPath)
	if err != nil {
		return nil, err
	}
	a := &App{Config: cfg, ConfigPath: configPath, Catalog: cat, Engine: eng, Store: st}
	a.DetectBrowser()
	return a, nil
}

func (a *App) Close() {
	if a.Store != nil {
		a.Store.Close()
	}
}
