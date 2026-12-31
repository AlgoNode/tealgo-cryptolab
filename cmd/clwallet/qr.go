package main

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	_ "image/jpeg"
	"image/png"
	"os"
	"path/filepath"
	"strings"

	"github.com/AlgoNode/tealgo-cryptolab/cmd/clwallet/internal/portable"
	"github.com/AlgoNode/tealgo-cryptolab/wallet"
	algo "github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

func (c cli) exchange(cmd, kind, profile, req, in, out string, camera int, names []string) error {
	switch kind {
	case "public", "request", "approval", "signed":
	default:
		return errors.New("choose -type public, request, approval or signed")
	}
	if req != "" && kind != "approval" && kind != "signed" {
		return errors.New("-request is only used for approval or signed frames")
	}
	var raw []byte
	var err error
	if cmd == "qr-export" {
		raw, err = read(in, portable.ChunkSize*portable.MaxFrames)
	} else if camera != -1 {
		if len(names) != 0 {
			return errors.New("choose either camera input or frame files")
		}
		raw, err = c.scanCamera(kind, camera)
	} else {
		raw, err = scanFrames(kind, names)
	}
	if err != nil {
		return err
	}
	if err = validatePayload(kind, profile, req, raw); err != nil {
		return err
	}
	if cmd == "qr-import" {
		if err = save(out, raw); err != nil {
			return err
		}
		fmt.Fprintf(c.out, "Imported %s (%d bytes)\n", kind, len(raw))
		return nil
	}
	frames := portable.SplitFrames(kind, raw)
	if err = writeFrames(out, frames); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Exported %s in %d QR frames\n", kind, len(frames))
	return nil
}

// Validate both directions. Only the four public wire formats may cross
// this boundary. In particular a key file or an arbitrary blob must fail.
func validatePayload(kind, profile, req string, raw []byte) error {
	if kind == "public" {
		_, err := parsePublic(raw)
		return err
	}
	p, w, err := loadWallet(profile)
	if err != nil {
		return err
	}
	switch kind {
	case "request":
		_, err = w.Decode(raw)
		return err
	case "approval":
		tx, err := loadRequest(w, req)
		if err != nil {
			return err
		}
		var a wallet.Approval
		if err = portable.ParseJSON(raw, &a); err != nil {
			return err
		}
		return w.Verify(tx, a)
	case "signed":
		var id string
		if req != "" {
			tx, err := loadRequest(w, req)
			if err != nil {
				return err
			}
			id = algo.GetTxID(tx)
		}
		_, err := checkSigned(p, w, id, raw)
		return err
	}
	return errors.New("unsupported payload")
}

// Rebuilding also checks the program, public keys, padding, argument order,
// and that there is exactly one signed transaction in the file.
func checkSigned(p policy, w *wallet.Wallet, expected string, raw []byte) ([]wallet.Approval, error) {
	invalid := errors.New("invalid signed wallet payment")
	var st types.SignedTxn
	if err := msgpack.Decode(raw, &st); err != nil {
		return nil, invalid
	}
	args := st.Lsig.Args
	quorum := p.Config.Mode == wallet.Quorum
	if (quorum && len(args) != 6) || (!quorum && len(args) != w.Required()) {
		return nil, invalid
	}
	approvals := make([]wallet.Approval, w.Required())
	id := algo.GetTxID(st.Txn)
	if expected != "" && expected != id {
		return nil, errors.New("signed transaction differs from the requested payment")
	}
	for i := range approvals {
		index, sig := i, args[i]
		if quorum {
			if len(args[2*i]) == 0 {
				return nil, invalid
			}
			index, sig = int(args[2*i][0]), args[2*i+1]
		}
		approvals[i] = wallet.Approval{TxID: id, Index: index, Signature: sig}
	}
	rebuilt, err := w.Assemble(st.Txn, approvals...)
	if err != nil || !bytes.Equal(rebuilt, raw) {
		return nil, invalid
	}
	return approvals, nil
}

func scanFrames(kind string, names []string) ([]byte, error) {
	if len(names) == 0 || len(names) > 2*portable.MaxFrames {
		return nil, errors.New("provide 1 to 128 frame images or scanner text files")
	}
	set := portable.FrameSet{Kind: kind}
	seen := 0
	for _, name := range names {
		lines, err := scanFile(name)
		if err != nil {
			return nil, fmt.Errorf("read frame %q: %w", name, err)
		}
		for _, line := range lines {
			seen++
			if seen > 2*portable.MaxFrames {
				return nil, errors.New("too many QR frames")
			}
			if err = set.Add(line); err != nil {
				return nil, err
			}
		}
	}
	return set.Payload()
}

func scanFile(name string) ([]string, error) {
	data, err := read(name, 8<<20)
	if err != nil {
		return nil, err
	}
	if bytes.HasPrefix(data, []byte("CLW1:")) {
		if len(data) > 128*1026 {
			return nil, errors.New("scanner text too long")
		}
		return strings.Split(strings.TrimSpace(strings.ReplaceAll(string(data), "\r\n", "\n")), "\n"), nil
	}
	cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || cfg.Width < 21 || cfg.Height < 21 || cfg.Width > 16000000/cfg.Height {
		return nil, errors.New("expected a QR PNG or JPEG up to 16 megapixels")
	}
	im, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	text, err := portable.DecodeQR(im)
	if err != nil {
		return nil, err
	}
	return []string{text}, nil
}

func writeFrames(dir string, frames []string) (err error) {
	if err = os.Mkdir(dir, 0700); err != nil {
		return err
	}
	var created []string
	defer func() {
		if err != nil {
			for _, name := range created {
				os.Remove(name)
			}
			os.Remove(dir)
		}
	}()

	for i, frame := range frames {
		code, e := portable.EncodeQR(frame, 800)
		if e != nil {
			return e
		}
		var buf bytes.Buffer
		if err = png.Encode(&buf, code); err != nil {
			return err
		}
		name := filepath.Join(dir, fmt.Sprintf("frame-%03d-of-%03d.png", i+1, len(frames)))
		if err = save(name, buf.Bytes()); err != nil {
			return err
		}
		created = append(created, name)
	}
	return nil
}
