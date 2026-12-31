package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/AlgoNode/tealgo-cryptolab/cmd/clwallet/internal/portable"
	_ "github.com/AlgoNode/tealgo-cryptolab/internal/nofallback"
	"github.com/AlgoNode/tealgo/tealtest"
	algo "github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

const testInput = "synthetic test passphrase\n"

func run(t *testing.T, args ...string) string {
	t.Helper()
	var output bytes.Buffer
	c := cli{strings.NewReader(testInput), &output, &output}
	if err := c.run(args); err != nil {
		t.Fatalf("%s: %v", args[0], err)
	}
	if strings.Contains(output.String(), strings.TrimSpace(testInput)) {
		t.Fatal("passphrase in output")
	}
	return strings.TrimSpace(output.String())
}
func reject(t *testing.T, args ...string) {
	t.Helper()
	var output bytes.Buffer
	c := cli{strings.NewReader(testInput), &output, &output}
	if err := c.run(args); err == nil {
		t.Fatalf("accepted %v", args)
	}
}
func file(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func TestKeyStorage(t *testing.T) {
	t.Chdir(t.TempDir())
	run(t, "keygen", "-passphrase-stdin", "-out", "a")
	raw := file(t, "a")
	if !bytes.HasPrefix(raw, []byte("age-encryption.org/v1\n-> scrypt ")) || bytes.Contains(raw, []byte(strings.TrimSpace(testInput))) {
		t.Fatal("unexpected key format")
	}
	info, err := os.Stat("a")
	if err != nil || runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		t.Fatal("unsafe key mode")
	}
	if save("a", nil) == nil || !bytes.Equal(raw, file(t, "a")) {
		t.Fatal("overwrote key")
	}
	run(t, "public", "-key", "a", "-passphrase-stdin", "-out", "recovered")
	if !bytes.Equal(file(t, "recovered"), file(t, "a.pub")) {
		t.Fatal("wrong public key")
	}
	if err := save("bad.pub", file(t, "a.pub")); err != nil {
		t.Fatal(err)
	}
	reject(t, "keygen", "-out", "bad", "-passphrase-stdin")
	var output bytes.Buffer
	c := cli{strings.NewReader("wrong\n"), &output, &output}
	if err := c.run([]string{"public", "-key", "a", "-out", "bad", "-passphrase-stdin"}); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	raw[len(raw)-1] ^= 1
	if err := save("corrupt", raw); err != nil {
		t.Fatal(err)
	}
	reject(t, "public", "-key", "corrupt", "-out", "bad", "-passphrase-stdin")
	reject(t, "public", "-key", "a", "-out", "bad")
	reject(t, "qr-export", "-type", "public", "-in", "a", "-out", "bad")
	if _, err := os.Stat("bad"); !os.IsNotExist(err) {
		t.Fatal("failed command wrote output")
	}
}

func roundTrip(t *testing.T, kind, src, dst string, opts ...string) {
	t.Helper()
	dir := dst + ".frames"
	run(t, append([]string{"qr-export", "-type", kind, "-in", src, "-out", dir}, opts...)...)
	frames, err := filepath.Glob(filepath.Join(dir, "*.png"))
	if err != nil || len(frames) == 0 {
		t.Fatal("missing frames", err)
	}
	slices.Reverse(frames)
	args := append([]string{"qr-import", "-type", kind, "-out", dst}, opts...)
	args = append(args, frames...)
	run(t, append(args, frames[0])...)
	if !bytes.Equal(file(t, src), file(t, dst)) {
		t.Fatal("changed in QR transit")
	}
	t.Logf("%s, %d bytes in %d frames", kind, len(file(t, src)), len(frames))
}

// Exercise the same offline workflow with and without a private ledger.
// Only this test harness submits the assembled bytes.
func TestPayments(t *testing.T) {
	t.Chdir(t.TempDir())
	var node *tealtest.Node
	dest := types.Address{1}
	sp := types.SuggestedParams{GenesisHash: bytes.Repeat([]byte{1}, 32), GenesisID: "private", FirstRoundValid: 1}
	if os.Getenv("TEALGO_ALGOD") != "" {
		node = tealtest.Start(t)
		dest = node.Account(t, 500000).Address
		var err error
		sp, err = node.Algod.SuggestedParams().Do(t.Context())
		if err != nil {
			t.Fatal(err)
		}
	}
	genesis := base64.StdEncoding.EncodeToString(sp.GenesisHash)
	for _, key := range []struct{ name, kind string }{{"a", "mldsa65"}, {"b", "mldsa65"}, {"c", "mldsa65"}, {"ed", "ed25519"}, {"small", "mldsa44"}} {
		run(t, "keygen", "-kind", key.kind, "-out", key.name, "-passphrase-stdin")
	}
	roundTrip(t, "public", "a.pub", "owner.pub")
	reject(t, "policy", "-mode", "quorum", "-genesis", genesis, "-m", "2", "-out", "duplicate", "a.pub", "owner.pub")
	for _, tc := range []struct {
		mode          string
		keys, signers []string
	}{
		{"quorum", []string{"-m", "2", "owner.pub", "b.pub", "c.pub"}, []string{"c", "a"}},
		{"hybrid", []string{"a.pub", "ed.pub"}, []string{"ed", "a"}},
		{"pay44", []string{"small.pub"}, []string{"small"}},
		{"pay65", []string{"a.pub"}, []string{"a"}},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			p := tc.mode
			addr := run(t, append([]string{"policy", "-mode", p, "-out", p, "-genesis", genesis}, tc.keys...)...)
			if addr != run(t, "address", "-wallet", p) {
				t.Fatal("wrong address")
			}
			if p == "quorum" {
				double := bytes.Replace(file(t, p), []byte("{"), []byte("{\"Address\":\"unexpected\","), 1)
				if err := save("ambiguous", double); err != nil {
					t.Fatal(err)
				}
				reject(t, "address", "-wallet", "ambiguous")
			}
			if node != nil {
				a, err := types.DecodeAddress(addr)
				if err != nil {
					t.Fatal(err)
				}
				node.Pay(t, a, 10000000)
			}
			txfile := p + ".tx"
			first := max(1, uint64(sp.FirstRoundValid))
			params := []string{"request", "-wallet", p, "-to", dest.String(), "-amount", "123456", "-first", strconv.FormatUint(first, 10), "-last", strconv.FormatUint(first+100, 10), "-genesis-id", sp.GenesisID, "-note", "test\x1b\n"}
			if p == "quorum" {
				// Exercise out-of-order animated capture of a multi-frame request.
				params[len(params)-1] += strings.Repeat("x", 920)
			}
			view := run(t, append(params, "-out", txfile)...)
			if p == "quorum" {
				roundTrip(t, "request", txfile, "offline.tx", "-wallet", p)
				txfile = "offline.tx"
			}
			if view != run(t, "inspect", "-wallet", p, "-request", txfile) || !strings.Contains(view, dest.String()) || !strings.Contains(view, "123456 microAlgos") || strings.Contains(view, "\x1b") {
				t.Fatal("payment review mismatch")
			}
			_, w, err := loadWallet(p)
			if err != nil {
				t.Fatal(err)
			}
			tx, err := loadRequest(w, txfile)
			if err != nil {
				t.Fatal(err)
			}
			id := algo.GetTxID(tx)
			if !strings.HasSuffix(view, id) {
				t.Fatal("unexpected txid")
			}
			reject(t, "sign", "-wallet", p, "-request", txfile, "-passphrase-stdin", "-key", "a", "-confirm", "wrong", "-out", "bad")
			var approvals []string
			for i, key := range tc.signers {
				path := p + key + ".json"
				run(t, "sign", "-wallet", p, "-request", txfile, "-passphrase-stdin", "-key", key, "-confirm", id, "-out", path)
				if p == "quorum" && i == 0 {
					roundTrip(t, "approval", path, "returned.json", "-wallet", p, "-request", txfile)
					path = "returned.json"
					run(t, append(params, "-amount", "123457", "-out", "other.tx")...)
					reject(t, "verify", "-wallet", p, "-request", "other.tx", "-in", path)
					reject(t, "qr-export", "-type", "approval", "-wallet", p, "-request", "other.tx", "-in", path, "-out", "bad")
				}
				run(t, "verify", "-wallet", p, "-request", txfile, "-in", path)
				if i == len(tc.signers)-1 || p == "hybrid" {
					path = mobileApproval(t, p, txfile, key, id)
				}
				approvals = append(approvals, path)
			}
			signed := p + ".txn"
			args := []string{"assemble", "-wallet", p, "-request", txfile, "-out", signed}
			reject(t, append(args, approvals[:len(approvals)-1]...)...)
			if len(approvals) > 1 {
				reject(t, append(args, approvals[0], approvals[0])...)
			}
			run(t, append(args, approvals...)...)
			if p == "quorum" {
				reject(t, "qr-export", "-type", "signed", "-wallet", p, "-request", "other.tx", "-in", signed, "-out", "bad")
				roundTrip(t, "signed", signed, "received.txn", "-wallet", p, "-request", txfile)
				signed = "received.txn"
			}
			raw := file(t, signed)
			raw = exerciseDesk(t, p, txfile, approvals, raw)
			if err = validatePayload("signed", p, "", raw); err != nil {
				t.Fatal(err)
			}
			if validatePayload("signed", p, "", append(raw, 1)) == nil {
				t.Fatal("accepted trailing data")
			}
			altered := bytes.Clone(raw)
			altered[len(raw)/2] ^= 1
			if validatePayload("signed", p, "", altered) == nil {
				t.Fatal("accepted modified signed payment")
			}
			if node != nil {
				got, err := node.Algod.SendRawTransaction(raw).Do(t.Context())
				if err != nil || got != id {
					t.Fatal(got, err)
				}
				res, err := transaction.WaitForConfirmation(node.Algod, got, 4, t.Context())
				if err != nil || res.ConfirmedRound == 0 {
					t.Fatal(err)
				}
				t.Logf("confirmed in private round %d", res.ConfirmedRound)
			}
		})
	}
}

func TestFrames(t *testing.T) {
	t.Chdir(t.TempDir())
	raw := bytes.Repeat([]byte{1}, portable.ChunkSize+1)
	a := portable.SplitFrames("request", raw)
	b := portable.SplitFrames("request", bytes.Repeat([]byte{2}, len(raw)))
	bad := strings.TrimSuffix(a[1], "AE") + "AI"
	for i, lines := range [][]string{{a[1], a[0], a[0]}, {a[1]}, {a[0], b[1]}, {a[0], a[1], bad}, {a[0], bad}, {strings.Replace(a[0], ":1:2:", ":0:2:", 1), a[1]}, {strings.Replace(a[0], ":1:2:", ":1:999:", 1)}} {
		name := fmt.Sprint(i)
		if err := save(name, []byte(strings.Join(lines, "\r\n"))); err != nil {
			t.Fatal(err)
		}
		got, err := scanFrames("request", []string{name})
		if i == 0 {
			if err != nil || !bytes.Equal(got, raw) {
				t.Fatal(err)
			}
			if _, err = scanFrames("signed", []string{name}); err == nil {
				t.Fatal("wrong type")
			}
		} else if err == nil {
			t.Fatal("accepted bad frames", i)
		}
	}
}
