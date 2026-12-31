package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/AlgoNode/tealgo-cryptolab/cmd/clwallet/internal/portable"
	"github.com/AlgoNode/tealgo-cryptolab/wallet"
	algo "github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// A payment session pins the decoded transaction in memory. All authorization,
// display and export paths use that same value, even if the input file changes.
type paymentSession struct {
	tx        types.Transaction
	id, dir   string
	approvals map[int]wallet.Approval
	chosen    map[int]bool
	signed    []byte
}

func ownerCount(p policy) int {
	if p.Config.Mode == wallet.Hybrid {
		return 2
	}
	return len(p.Config.Owners)
}

func (s *paymentSession) path(index int) string {
	return filepath.Join(s.dir, fmt.Sprintf("owner-%03d.json", index))
}

func resumePayment(root string, p policy, w *wallet.Wallet, raw []byte) (*paymentSession, error) {
	tx, err := w.Decode(raw)
	if err != nil {
		return nil, err
	}
	id := algo.GetTxID(tx)
	s := &paymentSession{tx: tx, id: id, dir: filepath.Join(root, id), approvals: make(map[int]wallet.Approval), chosen: make(map[int]bool)}
	if err = os.MkdirAll(s.dir, 0700); err != nil {
		return nil, err
	}
	if err = saveMatching(filepath.Join(s.dir, "request.msgpack"), raw); err != nil {
		return nil, err
	}
	for i := range ownerCount(p) {
		a, err := loadApproval(s.path(i))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || i != a.Index || w.Verify(tx, a) != nil {
			return nil, fmt.Errorf("invalid stored approval for owner %d", i)
		}
		s.record(w, a)
	}
	name := filepath.Join(s.dir, "signed.txn")
	signed, err := read(name, portable.MaxFrames*portable.ChunkSize)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err = s.acceptSigned(p, w, signed); err != nil {
		return nil, err
	}
	return s, nil
}

func saveMatching(path string, raw []byte) error {
	err := save(path, raw)
	if errors.Is(err, os.ErrExist) {
		old, e := read(path, int64(len(raw)))
		if e == nil && bytes.Equal(raw, old) {
			return nil
		}
	}
	return err
}

func (s *paymentSession) record(w *wallet.Wallet, a wallet.Approval) {
	s.approvals[a.Index] = a
	if len(s.chosen) < w.Required() {
		s.chosen[a.Index] = true
	}
}

func (s *paymentSession) admit(w *wallet.Wallet, a wallet.Approval) error {
	if err := w.Verify(s.tx, a); err != nil {
		return err
	}
	if _, exists := s.approvals[a.Index]; exists {
		return fmt.Errorf("owner %d already approved this payment", a.Index)
	}
	if err := saveJSON(s.path(a.Index), a); err != nil {
		return err
	}
	s.record(w, a)
	return nil
}

func (s *paymentSession) assemble(w *wallet.Wallet) error {
	if len(s.chosen) != w.Required() {
		return fmt.Errorf("select exactly %d verified owners", w.Required())
	}
	var approvals []wallet.Approval
	for i := range s.chosen {
		approvals = append(approvals, s.approvals[i])
	}
	raw, err := w.Assemble(s.tx, approvals...)
	if err != nil {
		return err
	}
	if err = saveMatching(filepath.Join(s.dir, "signed.txn"), raw); err != nil {
		return err
	}
	s.signed = raw
	return nil
}

func (s *paymentSession) acceptSigned(p policy, w *wallet.Wallet, raw []byte) error {
	approvals, err := checkSigned(p, w, s.id, raw)
	if err != nil {
		return err
	}
	if err = saveMatching(filepath.Join(s.dir, "signed.txn"), raw); err != nil {
		return err
	}
	clear(s.chosen)
	for _, a := range approvals {
		s.record(w, a)
	}
	s.signed = raw
	return nil
}
