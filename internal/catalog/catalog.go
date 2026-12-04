// Package catalog manages the URL category bundles.
package catalog

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"stg/assets"
	"stg/internal/config"
)

type Category struct {
	ID         string   `yaml:"id" json:"id"`
	Name       string   `yaml:"name" json:"name"`
	FortiGuard []string `yaml:"fortiguard,flow" json:"fortiguard"`
	URLs       []string `yaml:"urls" json:"urls"`
	// StreamURLs are pages that play media straight away. Stream mode uses
	// them when present, and falls back to URLs otherwise.
	StreamURLs []string `yaml:"stream_urls,omitempty" json:"stream_urls,omitempty"`
}

type Catalog struct {
	Version    int        `yaml:"version" json:"version"`
	Categories []Category `yaml:"categories" json:"categories"`
}

var idRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// Parse reads and validates a catalog.
func Parse(data []byte) (*Catalog, error) {
	var c Catalog
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("categories: %w", err)
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// Validate checks ids are unique and URLs are http(s).
func (c *Catalog) Validate() error {
	if c.Version == 0 {
		c.Version = 1
	}
	seen := map[string]bool{}
	for i := range c.Categories {
		cat := &c.Categories[i]
		cat.ID = strings.TrimSpace(cat.ID)
		cat.Name = strings.TrimSpace(cat.Name)
		if !idRe.MatchString(cat.ID) {
			return fmt.Errorf("categories: invalid id %q (use lowercase letters, digits and hyphens)", cat.ID)
		}
		if seen[cat.ID] {
			return fmt.Errorf("categories: duplicate id %q", cat.ID)
		}
		seen[cat.ID] = true
		if cat.Name == "" {
			cat.Name = cat.ID
		}
		for _, list := range [][]string{cat.URLs, cat.StreamURLs} {
			for j, raw := range list {
				raw = strings.TrimSpace(raw)
				u, err := url.Parse(raw)
				if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
					return fmt.Errorf("categories: %s: %q is not an http(s) URL", cat.ID, raw)
				}
				list[j] = raw
			}
		}
	}
	return nil
}

// Default returns the embedded catalog.
func Default() *Catalog {
	c, err := Parse(assets.Categories)
	if err != nil {
		panic("embedded categories.yaml is invalid: " + err.Error())
	}
	return c
}

// Load returns the user's catalog if one exists at path, else the default.
func Load(path string) (*Catalog, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Default(), nil
	}
	if err != nil {
		return nil, err
	}
	c, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// Marshal renders the catalog as YAML for export.
func (c *Catalog) Marshal() ([]byte, error) {
	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(c); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Save validates and writes the catalog as the user override.
func (c *Catalog) Save(path string) error {
	if err := c.Validate(); err != nil {
		return err
	}
	data, err := c.Marshal()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return config.WriteFileAtomic(path, data, 0o644)
}

// Get returns the category with the given id.
func (c *Catalog) Get(id string) (*Category, bool) {
	for i := range c.Categories {
		if c.Categories[i].ID == id {
			return &c.Categories[i], true
		}
	}
	return nil, false
}
