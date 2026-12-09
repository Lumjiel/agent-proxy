// Package clientassets embeds the client-side scripts so the broker can hand
// them out at /client/* without keeping a second copy in the repository.
//
// The source files live in scripts/ (the only copy); this package just exposes
// their bytes to the next/ server. go:embed can only embed the package
// directory and its subdirectories, so this file lives at the module root,
// where scripts/ is its subdirectory — a package in a subfolder could not reach
// ../scripts at all.
package clientassets

import _ "embed"

//go:embed scripts/ap
var Ap string

//go:embed scripts/git-credential
var GitCredential string

//go:embed scripts/install
var Install string
