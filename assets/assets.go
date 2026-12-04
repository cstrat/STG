// Package assets embeds the default category and signature files.
package assets

import _ "embed"

//go:embed categories.yaml
var Categories []byte

//go:embed signatures/fortinet.yaml
var FortinetSignatures []byte
