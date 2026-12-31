// Package wallet builds and authorizes standalone Algorand payments for the
// experimental CryptoLab AVM 14 LogicSigs. It needs no node and stores no
// private keys. Each signer must use a trusted Config and review the payment.
package wallet

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"

	"github.com/AlgoNode/tealgo-cryptolab"
	templates "github.com/AlgoNode/tealgo-cryptolab/examples"
	"github.com/AlgoNode/tealgo-cryptolab/internal/enrollment"
	"github.com/AlgoNode/tealgo/compiler"
	"github.com/AlgoNode/tealgo/compiler/front"
	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// Mode selects one of the embedded TealGo payment templates.
type Mode string

const (
	Pay44  Mode = "pay44"  // one ML-DSA-44 owner
	Pay65  Mode = "pay65"  // one ML-DSA-65 owner
	Hybrid Mode = "hybrid" // ML-DSA-65 and Ed25519, both required
	Quorum Mode = "quorum" // M distinct ML-DSA-65 owners
)

// Config contains only public information. Owners are raw ML-DSA public keys
// in template order. For Hybrid set Ed25519 too. Only Quorum takes Threshold.
// GenesisHash pins the signing network locally and does not change the address.
type Config struct {
	GenesisHash types.Digest
	Mode        Mode
	Owners      [][]byte
	Ed25519     ed25519.PublicKey
	Threshold   int
}

// Wallet is immutable after New. The compiled program determines its address.
type Wallet struct {
	mode     Mode
	genesis  types.Digest
	program  []byte
	address  types.Address
	owners   []*mldsa.PublicKey
	ed       ed25519.PublicKey
	quorum   bool
	required int
	argSizes []int
}

// packages is what the templates import, from the executable and not from a disk.
var packages = &front.Module{Path: "github.com/AlgoNode/tealgo-cryptolab", Files: cryptolab.Packages}

func literal(b []byte) string { return "0x" + hex.EncodeToString(b) }

// New validates the policy and compiles the corresponding bundled LogicSig.
// Check Address against a trusted record before funding or signing.
func New(c Config) (*Wallet, error) {
	if c.GenesisHash == (types.Digest{}) {
		return nil, errors.New("wallet: missing genesis hash")
	}
	w := &Wallet{genesis: c.GenesisHash, required: 1, mode: c.Mode}
	params := mldsa.MLDSA65()
	switch c.Mode {
	case Pay44:
		params = mldsa.MLDSA44()
	case Pay65:
	case Hybrid:
		if !enrollment.Ed25519(c.Ed25519) {
			return nil, errors.New("wallet: invalid Ed25519 key")
		}
		w.ed = bytes.Clone(c.Ed25519)
		w.required = 2
	case Quorum:
		if len(c.Owners) > 128 || c.Threshold < 1 || c.Threshold > 3 || c.Threshold > len(c.Owners) {
			return nil, errors.New("wallet: require 1 to 3 approvals from at most 128 owners")
		}
		w.quorum = true
		w.required = c.Threshold
	default:
		return nil, errors.New("wallet: unknown mode")
	}
	if !w.quorum && (len(c.Owners) != 1 || c.Threshold != 0) {
		return nil, errors.New("wallet: single and hybrid modes need one ML-DSA owner and no threshold")
	}
	if c.Mode != Hybrid && len(c.Ed25519) != 0 {
		return nil, errors.New("wallet: unexpected Ed25519 key")
	}
	seen := make(map[[32]byte]bool)
	var digests []byte
	for i, raw := range c.Owners {
		if !enrollment.MLDSAEncoding(raw, params.PublicKeySize()) {
			return nil, fmt.Errorf("wallet: invalid %s owner %d", params, i)
		}
		key, err := mldsa.NewPublicKey(params, bytes.Clone(raw))
		if err != nil {
			return nil, fmt.Errorf("wallet: owner %d: %w", i, err)
		}
		sum := sha256.Sum256(raw)
		if seen[sum] {
			return nil, fmt.Errorf("wallet: duplicate owner at %d", i)
		}
		seen[sum] = true
		w.owners = append(w.owners, key)
		digests = append(digests, sum[:]...)
	}
	defs := map[string]string{}
	if w.quorum {
		defs["OWNERS"] = literal(digests)
		defs["M"] = strconv.Itoa(w.required)
		// The program reads all three pairs, including empty trailing arguments.
		w.argSizes = make([]int, 6)
		for i := range w.required {
			w.argSizes[2*i] = 1 + params.PublicKeySize()
			w.argSizes[2*i+1] = params.SignatureSize()
		}
	} else {
		defs["OWNER"] = literal(w.owners[0].Bytes())
		w.argSizes = []int{params.SignatureSize()}
		if w.ed != nil {
			defs["EDKEY"] = literal(w.ed)
			w.argSizes = append(w.argSizes, ed25519.SignatureSize)
		}
	}
	name := string(c.Mode)
	src, err := templates.PaymentTemplate(name)
	if err != nil {
		return nil, err
	}
	art, err := compiler.BuildWith(name+".go", src, compiler.Options{AVM: 14, Templates: defs, Module: packages})
	if err != nil {
		return nil, fmt.Errorf("wallet: compile %s: %w", name, err)
	}
	if notes := art.Notes(); len(notes) > 0 {
		// The address of the wallet is that of its optimized program.
		return nil, fmt.Errorf("wallet: %s", notes[0])
	}
	w.program = art.Files["program.bin"]
	account, err := crypto.MakeLogicSigAccountEscrowChecked(w.program, nil)
	if err != nil {
		return nil, err
	}
	w.address, err = account.Address()
	if err != nil {
		return nil, err
	}
	return w, nil
}

// Address returns the escrow sender address.
func (w *Wallet) Address() types.Address { return w.address }

// Program returns a copy of the exact LogicSig bytecode.
func (w *Wallet) Program() []byte { return bytes.Clone(w.program) }

// Required returns the number of distinct approvals needed to assemble a payment.
func (w *Wallet) Required() int { return w.required }

// Mode returns the kind of the policy.
func (w *Wallet) Mode() Mode { return w.mode }
