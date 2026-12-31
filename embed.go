package cryptolab

import "embed"

// Packages holds the TealGo packages that the payment templates in
// examples import. So a wallet compiles them without this repository.
//
//go:embed pqauth/pqauth.go
var Packages embed.FS
