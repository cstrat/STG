// Package campaign defines campaigns and runs them.
package campaign

import (
	"bytes"
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"

	"stg/internal/catalog"
	"stg/internal/model"
	"stg/internal/sim"
)

type Campaign struct {
	Name          string `yaml:"name" json:"name"`
	Mode          string `yaml:"mode" json:"mode"`                     // hit | preview | crawl | stream
	WarningAction string `yaml:"warning_action" json:"warning_action"` // stop | proceed
	Random        bool   `yaml:"random" json:"random"`                 // pick URLs at random instead of in list order
	// Continuous repeats the whole campaign until it is stopped (or until
	// Duration has passed, when that is set), to keep traffic flowing.
	Continuous bool           `yaml:"continuous" json:"continuous"`
	Duration   model.Duration `yaml:"duration" json:"duration"`
	// Tabs is how many browser tabs Preview and Crawl use at once.
	Tabs int `yaml:"tabs" json:"tabs"`
	// TabSplit is how several tabs share the work. "url": the tabs take the
	// next URL from one list, so they work through a category together.
	// "category": each tab takes a whole category, and moves to the next
	// unclaimed category when it finishes.
	TabSplit string `yaml:"tab_split" json:"tab_split"`
	// Retry repeats a request that came back as an HTTP error (403, 429,
	// 5xx...), which sites often send to a first visit and not to a second.
	Retry         RetryOptions  `yaml:"retry" json:"retry"`
	Hit           HitOptions    `yaml:"hit" json:"hit"`
	Preview       PreviewOpts   `yaml:"preview" json:"preview"`
	Crawl         CrawlOptions  `yaml:"crawl" json:"crawl"`
	Stream        StreamOptions `yaml:"stream" json:"stream"`
	Categories    []Selection   `yaml:"categories" json:"categories"`
	SecurityTests []SecTest     `yaml:"security_tests,omitempty" json:"security_tests,omitempty"`
}

type HitOptions struct {
	Concurrency int            `yaml:"concurrency" json:"concurrency"`
	Pace        model.Duration `yaml:"pace" json:"pace"` // minimum gap between request starts
	Timeout     model.Duration `yaml:"timeout" json:"timeout"`
}

type RetryOptions struct {
	Count int            `yaml:"count" json:"count"` // extra tries after the first; 0 = never retry
	Delay model.Duration `yaml:"delay" json:"delay"` // pause before each retry
}

// MaxRetries is the most extra tries a campaign may ask for.
const MaxRetries = 5

type PreviewOpts struct {
	Display string         `yaml:"display" json:"display"` // screencast (headless, live thumbnail) | window (visible browser)
	Dwell   model.Duration `yaml:"dwell" json:"dwell"`     // time spent on each page in preview mode
}

type CrawlOptions struct {
	Depth       int            `yaml:"depth" json:"depth"`
	LoadTimeout model.Duration `yaml:"load_timeout" json:"load_timeout"`
	Dwell       model.Duration `yaml:"dwell" json:"dwell"`
}

type StreamOptions struct {
	Hold    model.Duration `yaml:"hold" json:"hold"`       // how long to keep playing
	Display string         `yaml:"display" json:"display"` // window (visible browser, the default) | screencast
}

// Selection picks URLs from one category bundle.
type Selection struct {
	ID     string        `yaml:"id" json:"id"`
	Count  int           `yaml:"count,omitempty" json:"count,omitempty"` // 0 = every URL in the bundle
	Expect string        `yaml:"expect,omitempty" json:"expect,omitempty"`
	Mode   string        `yaml:"mode,omitempty" json:"mode,omitempty"`
	Crawl  *CrawlOptions `yaml:"crawl,omitempty" json:"crawl,omitempty"`
}

// SecTest is one opt-in security simulation.
type SecTest = sim.Test

// MaxTabs is the most browser tabs a campaign may ask for.
const MaxTabs = 8

// Ways for several tabs to share the work (Campaign.TabSplit).
const (
	SplitURL      = "url"
	SplitCategory = "category"
)

// Defaults returns a campaign with every option at its default.
func Defaults() *Campaign {
	return &Campaign{
		Mode:          model.ModeHit,
		WarningAction: "stop",
		Tabs:          1,
		TabSplit:      SplitURL,
		Retry:         RetryOptions{Count: 1, Delay: model.Duration(2 * time.Second)},
		Hit:           HitOptions{Concurrency: 4, Pace: model.Duration(250 * time.Millisecond), Timeout: model.Duration(15 * time.Second)},
		Preview:       PreviewOpts{Display: "screencast", Dwell: model.Duration(2 * time.Second)},
		Crawl:         CrawlOptions{Depth: 2, LoadTimeout: model.Duration(15 * time.Second), Dwell: model.Duration(3 * time.Second)},
		Stream:        StreamOptions{Hold: model.Duration(30 * time.Second), Display: "window"},
	}
}

// Parse reads a campaign from YAML over the defaults and validates it
// (catalog may be nil to skip category checks).
func Parse(data []byte, cat *catalog.Catalog) (*Campaign, error) {
	c := Defaults()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil {
		return nil, fmt.Errorf("campaign: %w", err)
	}
	if err := c.Validate(cat); err != nil {
		return nil, err
	}
	return c, nil
}

// LoadFile parses the campaign at path.
func LoadFile(path string, cat *catalog.Catalog) (*Campaign, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data, cat)
}

func validMode(m string) bool {
	switch m {
	case model.ModeHit, model.ModePreview, model.ModeCrawl, model.ModeStream:
		return true
	}
	return false
}

// Validate normalises and checks the campaign.
func (c *Campaign) Validate(cat *catalog.Catalog) error {
	d := Defaults()
	if c.Name == "" {
		c.Name = "Campaign " + time.Now().Format("2006-01-02 15:04")
	}
	if c.Mode == "" {
		c.Mode = d.Mode
	}
	if !validMode(c.Mode) {
		return fmt.Errorf("campaign: mode must be hit, preview, crawl or stream")
	}
	if c.WarningAction == "" {
		c.WarningAction = "stop"
	}
	if c.WarningAction != "stop" && c.WarningAction != "proceed" {
		return fmt.Errorf("campaign: warning_action must be stop or proceed")
	}
	if c.Hit.Concurrency < 1 {
		c.Hit.Concurrency = d.Hit.Concurrency
	}
	if c.Hit.Timeout <= 0 {
		c.Hit.Timeout = d.Hit.Timeout
	}
	if c.Preview.Display == "" {
		c.Preview.Display = d.Preview.Display
	}
	if c.Preview.Display != "screencast" && c.Preview.Display != "window" {
		return fmt.Errorf("campaign: preview.display must be screencast or window")
	}
	if c.Crawl.Depth < 0 || c.Crawl.Depth > 10 {
		return fmt.Errorf("campaign: crawl.depth must be between 0 and 10")
	}
	if c.Crawl.LoadTimeout <= 0 {
		c.Crawl.LoadTimeout = d.Crawl.LoadTimeout
	}
	if c.Stream.Hold <= 0 {
		c.Stream.Hold = d.Stream.Hold
	}
	if c.Stream.Display == "" {
		c.Stream.Display = d.Stream.Display
	}
	if c.Stream.Display != "screencast" && c.Stream.Display != "window" {
		return fmt.Errorf("campaign: stream.display must be window or screencast")
	}
	if c.Tabs == 0 {
		c.Tabs = 1
	}
	if c.Tabs < 1 || c.Tabs > MaxTabs {
		return fmt.Errorf("campaign: tabs must be between 1 and %d", MaxTabs)
	}
	if c.Retry.Count < 0 || c.Retry.Count > MaxRetries {
		return fmt.Errorf("campaign: retry.count must be between 0 and %d", MaxRetries)
	}
	if c.Retry.Delay > model.Duration(time.Minute) {
		return fmt.Errorf("campaign: retry.delay may not exceed 1m")
	}
	if c.TabSplit == "" {
		c.TabSplit = SplitURL
	}
	if c.TabSplit != SplitURL && c.TabSplit != SplitCategory {
		return fmt.Errorf("campaign: tab_split must be url or category")
	}
	if c.Duration > 0 && !c.Continuous {
		return fmt.Errorf("campaign: duration only applies to a continuous campaign")
	}
	if len(c.Categories) == 0 && len(c.SecurityTests) == 0 {
		return fmt.Errorf("campaign: select at least one category or security test")
	}
	seen := map[string]bool{}
	for i := range c.Categories {
		s := &c.Categories[i]
		if seen[s.ID] {
			return fmt.Errorf("campaign: category %q listed twice", s.ID)
		}
		seen[s.ID] = true
		if cat != nil {
			if _, ok := cat.Get(s.ID); !ok {
				return fmt.Errorf("campaign: unknown category %q", s.ID)
			}
		}
		if s.Count < 0 {
			return fmt.Errorf("campaign: %s: count may not be negative", s.ID)
		}
		if s.Expect != "" && !model.ValidVerdict(s.Expect) {
			return fmt.Errorf("campaign: %s: expect must be allowed, blocked, warned or failed", s.ID)
		}
		if s.Mode != "" && !validMode(s.Mode) {
			return fmt.Errorf("campaign: %s: invalid mode %q", s.ID, s.Mode)
		}
	}
	for _, t := range c.SecurityTests {
		if sim.Name(t.Type) == "" {
			return fmt.Errorf("campaign: unknown security test %q", t.Type)
		}
		if t.Expect != "" && !model.ValidVerdict(t.Expect) {
			return fmt.Errorf("campaign: security test %s: invalid expect", t.Type)
		}
		if len(t.Data) > 0 || len(t.Methods) > 0 {
			if t.Type != sim.DLP {
				return fmt.Errorf("campaign: security test %s: data and methods apply to dlp only", t.Type)
			}
			if _, err := sim.DLPPreview(t.Data, t.Methods); err != nil {
				return fmt.Errorf("campaign: %w", err)
			}
		}
	}
	return nil
}

// Marshal renders the campaign as YAML.
func (c *Campaign) Marshal() []byte {
	b, _ := yaml.Marshal(c)
	return b
}
