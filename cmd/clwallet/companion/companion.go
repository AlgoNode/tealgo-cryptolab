// Package companion is the offline signer used by the Android app. Its
// gomobile API exposes encrypted keys, public data and detachable approvals.
package companion

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/png"

	"github.com/AlgoNode/tealgo-cryptolab/cmd/clwallet/internal/portable"
	"github.com/AlgoNode/tealgo-cryptolab/wallet"
	algo "github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// Sequence is a looping, public CLW1 transfer.
type Sequence struct{ frames []string }

func (s *Sequence) Count() int { return len(s.frames) }
func (s *Sequence) Frame(index int) ([]byte, error) {
	if index < 0 || index >= len(s.frames) {
		return nil, errors.New("frame out of range")
	}
	code, err := portable.EncodeQR(s.frames[index], 720)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err = png.Encode(&buf, code); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Key holds no plaintext private key or passphrase.
type Key struct {
	encrypted []byte
	public    []byte
}

func (k *Key) Encrypted() []byte   { return bytes.Clone(k.encrypted) }
func (k *Key) PublicQR() *Sequence { return &Sequence{portable.SplitFrames("public", k.public)} }

func keyFile(sk crypto.Signer, encrypted []byte) (*Key, error) {
	pub, err := portable.PublicPEM(sk.Public())
	if err != nil {
		return nil, err
	}
	return &Key{bytes.Clone(encrypted), pub}, nil
}

func Generate(kind string, pass []byte) (*Key, error) {
	defer clear(pass)
	if len(pass) < 12 || len(pass) > 4096 || bytes.ContainsAny(pass, "\r\n") {
		return nil, errors.New("use a passphrase of 12 to 4096 bytes on one line")
	}
	var sk crypto.Signer
	var err error
	switch kind {
	case "mldsa44":
		sk, err = mldsa.GenerateKey(mldsa.MLDSA44())
	case "mldsa65":
		sk, err = mldsa.GenerateKey(mldsa.MLDSA65())
	case "ed25519":
		_, sk, err = ed25519.GenerateKey(rand.Reader)
	default:
		return nil, errors.New("unsupported key type")
	}
	if err != nil {
		return nil, err
	}
	encrypted, err := portable.EncryptKey(sk, string(pass))
	if err != nil {
		return nil, err
	}
	return keyFile(sk, encrypted)
}

func unlock(encrypted, pass []byte) (crypto.Signer, error) {
	defer clear(pass)
	if len(encrypted) > 4096 || len(pass) == 0 || len(pass) > 4096 {
		return nil, errors.New("invalid key or passphrase size")
	}
	return portable.DecryptKey(encrypted, string(pass))
}
func OpenKey(encrypted, pass []byte) (*Key, error) {
	sk, err := unlock(encrypted, pass)
	if err != nil {
		return nil, err
	}
	return keyFile(sk, encrypted)
}

// Device pins the independently checked policy for every scan.
type Device struct {
	wallet *wallet.Wallet
	policy portable.Policy
}

func OpenPolicy(data []byte) (*Device, error) {
	if len(data) > 512<<10 {
		return nil, errors.New("wallet policy too large")
	}
	p, w, err := portable.ParsePolicy(data)
	if err != nil {
		return nil, err
	}
	return &Device{w, p}, nil
}
func (d *Device) Address() string { return d.policy.Address }
func (d *Device) Genesis() string {
	return base64.StdEncoding.EncodeToString(d.policy.Config.GenesisHash[:])
}
func (d *Device) Mode() string {
	cfg := d.policy.Config
	if cfg.Mode == wallet.Quorum {
		return fmt.Sprintf("%d of %d  ·  ML-DSA-65", d.wallet.Required(), len(cfg.Owners))
	}
	if cfg.Mode == wallet.Hybrid {
		return "ML-DSA-65 + Ed25519"
	}
	if cfg.Mode == wallet.Pay44 {
		return "ML-DSA-44"
	}
	return "ML-DSA-65"
}
func (d *Device) Request(data []byte) (*Payment, error) {
	tx, err := d.wallet.Decode(data)
	if err != nil {
		return nil, err
	}
	return &Payment{d, tx}, nil
}

// Scanner receives one request on a serial camera worker. Discard the
// scanner after completion, cancellation or a failed transfer.
type Scanner struct {
	device *Device
	parts  portable.FrameSet
}

func (d *Device) Scanner() *Scanner { return &Scanner{d, portable.FrameSet{Kind: "request"}} }
func (s *Scanner) Count() int       { return s.parts.Count }
func (s *Scanner) Total() int       { return len(s.parts.Parts) }

// Scan consumes a single camera luminance plane. A nil payment without
// an error means no readable QR or an incomplete transfer.
func (s *Scanner) Scan(y []byte, width, height, stride int) (*Payment, error) {
	if width < 21 || height < 21 || width > 4096 || height > 4096 || stride < width || stride > 8192 || len(y) < (height-1)*stride+width || len(y) > 16<<20 {
		return nil, errors.New("invalid camera buffer")
	}
	im := &image.Gray{Pix: y, Stride: stride, Rect: image.Rect(0, 0, width, height)}
	line, err := portable.DecodeQR(im)
	if err != nil {
		return nil, nil
	}
	if err = s.parts.Add(line); err != nil {
		return nil, err
	}
	if s.Count() != s.Total() {
		return nil, nil
	}
	raw, err := s.parts.Payload()
	if err != nil {
		return nil, err
	}
	return s.device.Request(raw)
}

// Payment is immutable. Review and signing always use the decoded transaction.
type Payment struct {
	device *Device
	tx     types.Transaction
}

func (p *Payment) ID() string        { return algo.GetTxID(p.tx) }
func (p *Payment) Recipient() string { return p.tx.Receiver.String() }
func (p *Payment) Amount() string {
	return fmt.Sprintf("%d.%06d", p.tx.Amount/1000000, p.tx.Amount%1000000)
}
func (p *Payment) Fee() string { return fmt.Sprintf("%d microAlgos", p.tx.Fee) }
func (p *Payment) Rounds() string {
	return fmt.Sprintf("%d through %d", p.tx.FirstValid, p.tx.LastValid)
}
func (p *Payment) Network() string { return fmt.Sprintf("%+q", p.tx.GenesisID) }
func (p *Payment) Note() string    { return fmt.Sprintf("%+q", p.tx.Note) }
func (p *Payment) Lease() string   { return fmt.Sprintf("%x", p.tx.Lease) }

type Approval struct {
	index int
	data  []byte
}

func (a *Approval) Owner() int    { return a.index }
func (a *Approval) Data() []byte  { return bytes.Clone(a.data) }
func (a *Approval) QR() *Sequence { return &Sequence{portable.SplitFrames("approval", a.data)} }

// Sign requires the reviewed transaction ID and verifies the returned
// approval inside the SDK. It returns no capability to sign another payment.
func (p *Payment) Sign(encrypted, pass []byte, reviewedID string) (*Approval, error) {
	defer clear(pass)
	if reviewedID != p.ID() {
		return nil, errors.New("payment differs from the reviewed ID")
	}
	sk, err := unlock(encrypted, pass)
	if err != nil {
		return nil, err
	}
	a, err := p.device.wallet.Sign(p.tx, sk)
	if err != nil {
		return nil, err
	}
	raw, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return nil, err
	}
	return &Approval{a.Index, append(raw, '\n')}, nil
}
