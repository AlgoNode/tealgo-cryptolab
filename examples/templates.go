// Package cryptolab provides the TealGo payment templates used by the wallet SDK.
package cryptolab

import "embed"

//go:embed testdata/pay44.go testdata/pay65.go testdata/hybrid.go testdata/quorum.go
var payments embed.FS

// PaymentTemplate reads one of the four embedded LogicSig sources by base name.
func PaymentTemplate(name string) ([]byte, error) {
	return payments.ReadFile("testdata/" + name + ".go")
}
