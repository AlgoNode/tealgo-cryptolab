//go:build go1.27

package ledger_test

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"math/big"
	"math/rand/v2"
	"os"
	"strings"
	"testing"

	"github.com/AlgoNode/tealgo-cryptolab"
	"github.com/AlgoNode/tealgo/tealtest"
	"github.com/algorand/go-algorand-sdk/v2/client/v2/common/models"
	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// TestLibrary calls the exported functions of the packages of CryptoLab with
// raw bytes and compares them with Go. Inputs that only one check refuses are
// valid in all other ways: their hashes and signatures fit. A complaint names the
// function, and mutants.sh needs it for each broken copy, whose module
// CRYPTOLAB_BROKEN names.
func TestLibrary(t *testing.T) {
	module := cmp.Or(os.Getenv("CRYPTOLAB_BROKEN"), "..")
	n := tealtest.Start(t)
	user := n.Account(t, 100_000_000)
	for _, p := range []struct {
		name  string
		check func(*library)
	}{
		{"chaintree", (*library).chaintree}, {"commitment", (*library).commitment}, {"field31", (*library).field31},
		{"hashchain", (*library).hashchain}, {"hashsig", (*library).hashsig}, {"hybrid", (*library).hybrid},
		{"ivrf", (*library).ivrf}, {"kdf", (*library).kdf}, {"lottery", (*library).lottery}, {"merkle", (*library).merkle},
		{"polynomial", (*library).polynomial}, {"pqauth", (*library).pqauth}, {"reedsolomon", (*library).reedsolomon},
		{"sampler", (*library).sampler}, {"sortedset", (*library).sortedset}, {"transparency", (*library).transparency},
	} {
		t.Run(p.name, func(t *testing.T) {
			c := tealtest.Build(t, module+"/testdata/library/"+p.name+".go", nil)
			p.check(&library{T: t, App: must[*tealtest.App](t)(n.Create(c, user, "create")), name: p.name, from: user})
		})
	}
}

type library struct {
	*testing.T
	*tealtest.App
	name  string
	from  crypto.Account
	first uint64 // the first valid round, if not zero
}

// refusal is the text of the check that has to stop a call.
type refusal string

func (c *library) wrong(function, format string, args ...any) {
	c.Helper()
	c.Errorf("WRONG "+c.name+"."+function+": "+format, args...)
}

func (c *library) params(function string, args ...any) transaction.AddMethodCallParams {
	c.Helper()
	p := must[transaction.AddMethodCallParams](c.T)(c.Params(c.from, strings.ToLower(function), args...))
	p.SuggestedParams.Fee = 100_000 // long arguments cost more
	if c.first != 0 {
		p.SuggestedParams.FirstRoundValid = types.Round(c.first)
		p.SuggestedParams.LastRoundValid = types.Round(c.first + 200)
	}
	return p
}

// want simulates a call with all the budget that a simulation can have.
func (c *library) want(function string, want any, args ...any) {
	c.Helper()
	c.wants(function, want, c.params(function, args...))
}

func (c *library) wants(function string, want any, p transaction.AddMethodCallParams) {
	c.Helper()
	var g transaction.AtomicTransactionComposer
	if err := tealtest.Add(&g, p); err != nil {
		c.Fatal(err)
	}
	r, err := g.Simulate(context.Background(), c.Node.Algod, models.SimulateRequest{ExtraOpcodeBudget: 320_000})
	if err != nil {
		c.Fatal(err)
	}
	if text := r.SimulateResponse.TxnGroups[0].FailureMessage; text != "" {
		var f *tealtest.Failure
		if !errors.As(c.Node.Explain(errors.New(text)), &f) {
			c.Fatal(text)
		}
		if reason, ok := want.(refusal); !ok {
			c.wrong(function, "want %v, got refusal %.300v", want, f)
		} else if f.Message != string(reason) {
			c.wrong(function, "want refusal %q, got another one %.300v", string(reason), f)
		}
		return
	}
	var got any
	if len(r.MethodResults) == 1 {
		if err := r.MethodResults[0].DecodeError; err != nil {
			c.Fatal(err)
		}
		got = r.MethodResults[0].ReturnValue
	}
	if reason, ok := want.(refusal); ok {
		c.wrong(function, "want refusal %q, got %v", string(reason), got)
	} else if b, ok := want.([]byte); ok {
		if !bytes.Equal(labBytes(c.T, got), b) {
			c.wrong(function, "want %x, got %x", b, labBytes(c.T, got))
		}
	} else if got != want {
		c.wrong(function, "want %v, got %v", want, got)
	}
}

// noise is a repeatable source of keys, siblings and messages.
var noise = rand.NewChaCha8([32]byte{7})

func random(size int) []byte {
	b := make([]byte, size)
	noise.Read(b)
	return b
}

func sum(parts ...[]byte) []byte {
	h := sha256.Sum256(bytes.Join(parts, nil))
	return h[:]
}

func be64(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }
func be32(v uint64) []byte { return binary.BigEndian.AppendUint32(nil, uint32(v)) }

// other returns the bytes with one bit changed.
func other(b []byte) []byte {
	b = bytes.Clone(b)
	b[len(b)-1] ^= 1
	return b
}

func longer(b []byte) []byte { return append(bytes.Clone(b), 0) }

// climb is the root above a node with any number of siblings.
func climb(node []byte, index uint64, path []byte) []byte {
	for ; len(path) > 0; path, index = path[32:], index/2 {
		if index%2 == 0 {
			node = sum(be32(5), node, path[:32])
		} else {
			node = sum(be32(5), path[:32], node)
		}
	}
	return node
}

func (c *library) merkle() {
	for _, v := range [][]byte{{}, random(8), random(100)} {
		c.want("Leaf", sum(be32(4), v), v)
	}
	value := random(40)
	leaf := sum(be32(4), value)
	for _, depth := range []uint64{8, 12, 16, 20} {
		path := random(int(32 * depth))
		for _, index := range []uint64{0, 0x55555, 0xaaaaa, 0xfffff} { // both directions at each level
			index &= 1<<depth - 1
			root := climb(leaf, index, path)
			c.want("Root", root, leaf, index, path)
			c.want("Verify", true, root, depth, index, value, path)
			c.want("Verify", false, other(root), depth, index, value, path)
			c.want("Verify", false, root, depth, index, other(value), path)
			c.want("Verify", false, root, depth, index^1, value, path)
		}
		// Root would take the low bits, so a leaf would have several numbers.
		c.want("Root", refusal("leaf index"), leaf, uint64(1)<<depth, path)
		// A shorter tree under the same root has a node of the taller one as a leaf.
		for _, trusted := range []uint64{0, depth - 4, depth - 1, depth + 1, depth + 4} {
			c.want("Verify", refusal("wrong tree depth"), climb(leaf, 0, path), trusted, uint64(0), value, path)
		}
	}
	for _, size := range []int{31, 33} {
		c.want("Root", refusal("node width"), random(size), uint64(0), random(256))
	}
	for _, size := range []int{0, 32, 224, 257, 288, 416, 480, 544, 608, 672} {
		c.want("Root", refusal("path width"), leaf, uint64(0), random(size))
	}
	c.want("Verify", refusal("wrong tree depth"), random(32), uint64(21), uint64(0), value, random(21*32))
	c.want("Verify", refusal("wrong tree depth"), random(32), uint64(1)<<59, uint64(0), value, []byte{})
}

func (c *library) chaintree() {
	chains := cryptolab.NewChains([32]byte{1})
	root := chains.Root()
	for _, slot := range []uint64{1, 2, 8, 9, 0x5555, 0x2aaa, 32761, 32768} {
		link, path, _ := chains.Open(slot)
		c.want("Verify", true, root[:], slot, link[:], path[:])
		c.want("Verify", false, other(root[:]), slot, link[:], path[:])
		c.want("Verify", false, root[:], slot, other(link[:]), path[:])
		c.want("Verify", false, root[:], slot, link[:], other(path[:]))
		c.want("Verify", false, root[:], slot%32768+1, link[:], path[:])
	}
	link, path, _ := chains.Open(1)
	c.want("Verify", refusal("chain slot"), root[:], uint64(0), link[:], path[:])
	c.want("Verify", refusal("chain slot"), root[:], uint64(32769), link[:], path[:])
	for _, size := range []int{31, 33} {
		link := random(size)
		c.want("Verify", refusal("chain widths"), climb(sum(be32(3), link), 0, path[:]), uint64(1), link, path[:])
	}
	for _, size := range []int{256, 640} { // a tree of another height
		path := random(size)
		c.want("Verify", refusal("chain widths"), climb(sum(be32(3), link[:]), 0, path), uint64(1), link[:], path)
	}
}

func (c *library) commitment() {
	context, salt := random(32), random(32)
	for _, size := range []int{0, 1, 300, 1024} {
		value := random(size)
		h, _ := cryptolab.Commit([32]byte(context), [32]byte(salt), value)
		c.want("Digest", h[:], context, salt, value)
		c.want("Verify", true, h[:], context, salt, value)
		c.want("Verify", false, other(h[:]), context, salt, value)
		c.want("Verify", false, h[:], other(context), salt, value)
		c.want("Verify", false, h[:], context, other(salt), value)
		if size > 0 {
			c.want("Verify", false, h[:], context, salt, other(value))
			c.want("Verify", false, h[:], context, salt, value[1:])
		}
	}
	for _, size := range []int{31, 33} {
		c.want("Digest", refusal("commitment input"), random(size), salt, []byte{})
		c.want("Digest", refusal("commitment input"), context, random(size), []byte{})
		c.want("Verify", refusal("commitment width"), random(size), context, salt, []byte{})
	}
	c.want("Digest", refusal("commitment input"), context, salt, random(1025))
}

func (c *library) field31() {
	const p = cryptolab.Prime31
	mod := new(big.Int).SetUint64(p)
	number := func(v uint64) *big.Int { return new(big.Int).SetUint64(v) }
	residue := func(v *big.Int) uint64 { return new(big.Int).Mod(v, mod).Uint64() }
	values := []uint64{0, 1, 2, 37, 1 << 30, p - 2, p - 1}
	for _, a := range values {
		for _, b := range values {
			x, y := number(a), number(b)
			c.want("Add", residue(new(big.Int).Add(x, y)), a, b)
			c.want("Sub", residue(new(big.Int).Sub(x, y)), a, b)
			c.want("Mul", residue(new(big.Int).Mul(x, y)), a, b)
			if b == 0 {
				c.want("Div", refusal("noninvertible"), a, b)
			} else {
				c.want("Div", residue(new(big.Int).Mul(x, new(big.Int).ModInverse(y, mod))), a, b)
			}
		}
		for _, e := range []uint64{0, 1, 2, p - 1, p, math.MaxUint64} {
			c.want("Power", new(big.Int).Exp(number(a), number(e), mod).Uint64(), a, e)
		}
		if a > 0 {
			c.want("Inv", new(big.Int).ModInverse(number(a), mod).Uint64(), a)
		}
	}
	for _, v := range []uint64{p, p + 1, 1 << 40} {
		for _, f := range []string{"Add", "Sub", "Mul"} {
			c.want(f, refusal("field element"), v, uint64(1))
			c.want(f, refusal("field element"), uint64(1), v)
		}
		c.want("Power", refusal("field element"), v, uint64(1))
		c.want("Div", refusal("field element"), v, uint64(1))
		c.want("Div", refusal("noninvertible"), uint64(1), v)
		c.want("Inv", refusal("noninvertible"), v)
	}
	c.want("Inv", refusal("noninvertible"), uint64(0))
}

func (c *library) hashchain() {
	link := random(32)
	for steps := range uint64(16) {
		steps++
		anchor, _ := cryptolab.Advance([32]byte(link), steps)
		c.want("Advance", anchor[:], link, steps)
		c.want("Verify", true, anchor[:], link, steps)
		c.want("Verify", false, other(anchor[:]), link, steps)
		c.want("Verify", false, anchor[:], other(link), steps)
		c.want("Verify", false, anchor[:], link, steps%16+1)
	}
	// Without a step the published anchor would open itself.
	c.want("Verify", refusal("chain input"), link, link, uint64(0))
	c.want("Advance", refusal("chain input"), link, uint64(0))
	c.want("Advance", refusal("chain input"), link, uint64(17))
	for _, size := range []int{31, 33} {
		c.want("Advance", refusal("chain input"), random(size), uint64(1))
		c.want("Verify", refusal("anchor width"), random(size), link, uint64(1))
	}
}

// lms makes a signature of random parts and the public key that it fits. With
// the index 1024 and above there is no such leaf, but the ten steps still end.
func lms(q uint64, message []byte) (pk, sig []byte, steps uint64) {
	id := random(16)
	sig = bytes.Join([][]byte{be32(q), be32(3), random(32 + 67*32), be32(6), random(320)}, nil)
	short := func(v uint64) []byte { return be32(v)[2:] }
	digits := sum(id, be32(q), short(0x8181), sig[8:40], message)
	check := uint64(0)
	for _, b := range digits {
		check += 30 - uint64(b>>4) - uint64(b&15)
	}
	digits = append(digits, short(check<<4)...)
	keys := bytes.Join([][]byte{id, be32(q), short(0x8080)}, nil)
	for i := range uint64(67) {
		x := sig[40+32*i:][:32]
		for j := digits[i/2] >> (4 - 4*(i%2)) & 15; j < 15; j++ {
			x = sum(id, be32(q), short(i), []byte{j}, x)
			steps++
		}
		keys = append(keys, x...)
	}
	r := q + 1024
	node := sum(id, be32(r), short(0x8282), sum(keys))
	for i := range 10 {
		left, right := node, sig[2188+32*i:][:32]
		if r%2 == 1 {
			left, right = right, left
		}
		r /= 2
		node = sum(id, be32(r), short(0x8383), left, right)
	}
	return bytes.Join([][]byte{be32(6), be32(3), id, node}, nil), sig, steps
}

func (c *library) hashsig() {
	for i, q := range []uint64{0, 0x155, 0x2aa, 1023} {
		message := random([]int{0, 56, 1000, 4042}[i])
		pk, sig, steps := lms(q, message)
		if !cryptolab.VerifyLMS(pk, message, sig) {
			c.Fatal("the test signs wrong")
		}
		c.want("Verify10", true, pk, message, sig)
		c.want("Steps10", steps, pk, message, sig)
		for _, at := range []int{0, 8, 40, 40 + 64*32, 40 + 66*32, 2188, 2507} { // index, salt, digits, checksum, path
			bad := bytes.Clone(sig)
			bad[at+3*(1-min(at, 1))] ^= 1
			c.want("Verify10", false, pk, message, bad)
		}
		c.want("Verify10", false, other(pk), message, sig)
		pk[8] ^= 1
		c.want("Verify10", false, pk, message, sig)
	}
	for range 10 {
		message := random(20)
		pk, sig, steps := lms(5, message)
		c.want("Steps10", steps, pk, message, sig)
	}
	message := random(4043)
	pk, sig, _ := lms(5, message)
	c.want("Steps10", refusal("LMS widths"), pk, message, sig)
	c.want("Verify10", refusal("LMS widths"), pk, message, sig)
	message = random(20)
	pk, sig, _ = lms(5, message)
	for _, f := range []string{"Steps10", "Verify10"} {
		c.want(f, refusal("LMS widths"), pk[:55], message, sig)
		c.want(f, refusal("LMS widths"), longer(pk), message, sig)
		c.want(f, refusal("LMS widths"), pk, message, sig[:2507])
		c.want(f, refusal("LMS widths"), pk, message, longer(sig))
	}
	// The type codes are not part of what is hashed.
	for _, at := range []int{3, 7} {
		bad := bytes.Clone(pk)
		bad[at] ^= 1
		c.want("Verify10", refusal("LMS key type"), bad, message, sig)
	}
	for _, at := range []int{7, 2187} {
		bad := bytes.Clone(sig)
		bad[at] ^= 1
		c.want("Verify10", refusal("LMS signature type"), pk, message, bad)
	}
	for _, q := range []uint64{1024, 5000} {
		pk, sig, _ := lms(q, message)
		c.want("Verify10", refusal("LMS index"), pk, message, sig)
	}
}

func mlKey(t *testing.T, params mldsa.Parameters) *mldsa.PrivateKey {
	t.Helper()
	return must[*mldsa.PrivateKey](t)(mldsa.NewPrivateKey(params, random(mldsa.PrivateKeySize)))
}

func mlSign(t *testing.T, key *mldsa.PrivateKey, message []byte, domain string) []byte {
	t.Helper()
	return must[[]byte](t)(key.Sign(nil, message, &mldsa.Options{Context: domain}))
}

func (c *library) genesis() []byte {
	return must[types.SuggestedParams](c.T)(c.Node.Algod.SuggestedParams().Do(context.Background())).GenesisHash
}

func (c *library) hybrid() {
	const domain = "CryptoLab/hybrid/v1"
	ml, ml2 := mlKey(c.T, mldsa.MLDSA65()), mlKey(c.T, mldsa.MLDSA65())
	ed, ed2 := ed25519.NewKeyFromSeed(random(32)), ed25519.NewKeyFromSeed(random(32))
	key, key2 := ml.PublicKey().Bytes(), ml2.PublicKey().Bytes()
	edKey, edKey2 := []byte(ed.Public().(ed25519.PublicKey)), []byte(ed2.Public().(ed25519.PublicKey))
	genesis, sender := c.genesis(), c.from.Address[:]
	pair, digest := sum(key, edKey), random(32)
	payload := func(genesis []byte, app uint64, sender []byte, nonce uint64, pair, digest []byte) []byte {
		return bytes.Join([][]byte{genesis, be64(app), sender, be64(nonce), pair, digest}, nil)
	}
	signed := func(p []byte) (sig, edSig []byte) {
		return mlSign(c.T, ml, p, domain), ed25519.Sign(ed, append([]byte(domain), p...))
	}
	good := payload(genesis, c.ID, sender, 5, pair, digest)
	sig, edSig := signed(good)
	action := func(want any, pair []byte, nonce uint64, digest, sig, key, edSig, edKey []byte) {
		c.Helper()
		c.want("Action65", want, pair, nonce, digest, sig, key, edSig, edKey)
	}
	action(true, pair, 5, digest, sig, key, edSig, edKey)
	action(false, pair, 6, digest, sig, key, edSig, edKey)
	action(false, pair, 5, other(digest), sig, key, edSig, edKey)
	// One of the two signatures is not enough.
	action(false, pair, 5, digest, other(sig), key, edSig, edKey)
	action(false, pair, 5, digest, sig, key, other(edSig), edKey)
	action(false, pair, 5, digest, mlSign(c.T, ml, good, "CryptoLab/action/v1"), key, edSig, edKey)
	action(false, pair, 5, digest, sig, key, ed25519.Sign(ed, good), edKey)
	for _, p := range [][]byte{
		payload(random(32), c.ID, sender, 5, pair, digest), payload(genesis, c.ID+1, sender, 5, pair, digest),
		payload(genesis, c.ID, random(32), 5, pair, digest), payload(genesis, c.ID, sender, 5, random(32), digest),
	} {
		s, e := signed(p)
		action(false, pair, 5, digest, s, key, e, edKey)
	}
	// Good signatures of keys that are not registered.
	action(refusal("unregistered keys"), pair, 5, digest, mlSign(c.T, ml2, good, domain), key2, edSig, edKey)
	action(refusal("unregistered keys"), pair, 5, digest, sig, key, ed25519.Sign(ed2, append([]byte(domain), good...)), edKey2)
	action(refusal("action widths"), longer(pair), 5, digest, sig, key, edSig, edKey)
	for _, digest := range [][]byte{digest[:31], longer(digest)} {
		s, e := signed(payload(genesis, c.ID, sender, 5, pair, digest))
		action(refusal("action widths"), pair, 5, digest, s, key, e, edKey)
	}
	// The hash of the pair does not say where one key ends.
	action(refusal("hybrid widths"), pair, 5, digest, sig, append(bytes.Clone(key), edKey[0]), edSig, edKey[1:])
	action(refusal("hybrid widths"), sum(longer(key), edKey), 5, digest, sig, longer(key), edSig, edKey)
	action(refusal("hybrid widths"), sum(key, longer(edKey)), 5, digest, sig, key, edSig, longer(edKey))
	action(refusal("hybrid widths"), pair, 5, digest, longer(sig), key, edSig, edKey)
	action(refusal("hybrid widths"), pair, 5, digest, sig, key, longer(edSig), edKey)
}

func (c *library) ivrf() {
	open := func(slot uint64) (key, proof []byte) {
		salt := random(16)
		proof = random(656)
		return append(salt, climb(sum(be32(4), salt, be32(slot), proof[:16]), slot, proof[16:])...), proof
	}
	for i, slot := range []uint64{0, 0x55555, 0xaaaaa, 0xfffff} {
		key, proof := open(slot)
		message := random([]int{0, 7, 300, 4012}[i])
		out, ok := cryptolab.Verify20([48]byte(key), slot, message, proof)
		if !ok {
			c.Fatal("the test opens wrong")
		}
		c.want("Verify20", out[:], key, slot, message, proof)
		c.want("Verify20", refusal("table path"), other(key), slot, message, proof)
		c.want("Verify20", refusal("table path"), key, slot^1, message, proof)
		c.want("Verify20", refusal("table path"), key, slot, message, other(proof))
		proof[15] ^= 1
		c.want("Verify20", refusal("table path"), key, slot, message, proof)
	}
	key, proof := open(3)
	c.want("Verify20", refusal("table widths"), key[:47], uint64(3), []byte{}, proof)
	c.want("Verify20", refusal("table widths"), longer(key), uint64(3), []byte{}, proof)
	c.want("Verify20", refusal("table widths"), key, uint64(3), []byte{}, longer(proof))
	c.want("Verify20", refusal("table input"), key, uint64(3), random(4013), proof)
	// The hash takes four bytes of the slot.
	c.want("Verify20", refusal("table input"), key, uint64(1<<32+3), []byte{}, proof)
	key, proof = open(1 << 20)
	c.want("Verify20", refusal("table input"), key, uint64(1<<20), []byte{}, proof)
}

func (c *library) kdf() {
	mac := func(key, message []byte) []byte {
		h := hmac.New(sha256.New, key)
		h.Write(message)
		return h.Sum(nil)
	}
	for _, size := range []int{0, 20, 63, 64, 65, 131} {
		for _, length := range []int{0, 50, 4032} {
			key, message := random(size), random(length)
			c.want("HMAC", mac(key, message), key, message)
			c.want("ExtractKey", mac(key, message), key, message)
		}
	}
	c.want("HMAC", refusal("HMAC message"), []byte{1}, random(4033))
	prk := random(32)
	for _, size := range []uint64{1, 31, 32, 33, 64, 65, 96, 97, 128} {
		for _, length := range []int{0, 11, 3999} {
			info, salt, ikm := random(length), random(13), random(22)
			c.want("Expand", must[[]byte](c.T)(hkdf.Expand(sha256.New, prk, string(info), int(size))), prk, info, size)
			c.want("HKDF", must[[]byte](c.T)(hkdf.Key(sha256.New, ikm, salt, string(info), int(size))), salt, ikm, info, size)
		}
	}
	for _, size := range []uint64{0, 129, 160} {
		c.want("Expand", refusal("HKDF input"), prk, []byte{}, size)
	}
	c.want("Expand", refusal("HKDF input"), prk[:31], []byte{}, uint64(32))
	c.want("Expand", refusal("HKDF input"), longer(prk), []byte{}, uint64(32))
	c.want("Expand", refusal("HKDF input"), prk, random(4000), uint64(32))
}

// residues are random field elements in four bytes each.
func residues(count int) []byte {
	var b []byte
	for range count {
		b = append(b, be32(binary.BigEndian.Uint64(random(8))%cryptolab.Prime31)...)
	}
	return b
}

func (c *library) polynomial() {
	const p = cryptolab.Prime31
	for count := range 16 {
		coeff := residues(count + 1)
		for _, x := range []uint64{0, 1, p - 1, uint64(binary.BigEndian.Uint32(residues(1)))} {
			y, _ := cryptolab.Eval31(coeff, x)
			c.want("Eval", y, coeff, x)
		}
	}
	for _, size := range []int{0, 5, 6, 68} {
		c.want("Eval", refusal("polynomial input"), residues(17)[:size], uint64(1))
	}
	c.want("Eval", refusal("polynomial input"), residues(2), p)
	for i := range 3 {
		coeff := residues(3)
		copy(coeff[4*i:], be32(p))
		c.want("Eval", refusal("coefficient"), coeff, uint64(1))
	}
	for count := range 4 {
		for range 4 {
			points := residues(2 * (count + 1))
			for _, x := range []uint64{0, p - 1, uint64(binary.BigEndian.Uint32(points))} {
				y, ok := cryptolab.Interpolate31(points, x)
				if !ok {
					c.Fatal("the points of the test repeat")
				}
				c.want("Interpolate", y, points, x)
			}
		}
	}
	for _, size := range []int{0, 4, 12, 40} {
		c.want("Interpolate", refusal("point input"), residues(10)[:size], uint64(1))
	}
	points := residues(6)
	c.want("Interpolate", refusal("point input"), points, p)
	change := func(at int, v []byte) []byte {
		b := bytes.Clone(points)
		copy(b[at:], v)
		return b
	}
	c.want("Interpolate", refusal("point"), change(0, be32(p)), uint64(1))
	c.want("Interpolate", refusal("point"), change(0, be32(p))[:8], uint64(1))
	for _, at := range []int{4, 12, 20} {
		c.want("Interpolate", refusal("point"), change(at, be32(p)), uint64(1))
	}
	for _, at := range []int{8, 16} {
		c.want("Interpolate", refusal("coordinate"), change(at, be32(p)), uint64(1))
		c.want("Interpolate", refusal("noninvertible"), change(at, points[:4]), uint64(1))
	}
}

func (c *library) pqauth() {
	const pay, act = "CryptoLab/pay/v1", "CryptoLab/action/v1"
	id := random(32)
	ed := ed25519.NewKeyFromSeed(random(32))
	edKey, edSig := []byte(ed.Public().(ed25519.PublicKey)), ed25519.Sign(ed, append([]byte(pay), id...))
	var keys []*mldsa.PrivateKey
	for function, params := range map[string]mldsa.Parameters{"Pay44": mldsa.MLDSA44(), "Pay65": mldsa.MLDSA65()} {
		k := mlKey(c.T, params)
		text := refusal("ML-DSA-" + function[3:] + " widths")
		key, sig := k.PublicKey().Bytes(), mlSign(c.T, k, id, pay)
		c.want(function, true, id, sig, key)
		c.want(function, false, other(id), sig, key)
		c.want(function, false, id, other(sig), key)
		c.want(function, false, id, sig, mlKey(c.T, params).PublicKey().Bytes())
		c.want(function, false, id, mlSign(c.T, k, id, act), key)
		for _, id := range [][]byte{id[:31], longer(id)} {
			c.want(function, text, id, mlSign(c.T, k, id, pay), key)
		}
		c.want(function, text, id, sig[1:], key)
		c.want(function, text, id, longer(sig), key)
		c.want(function, text, id, sig, key[1:])
		c.want(function, text, id, sig, longer(key))
	}
	var owners []byte
	var part, sigs [][]byte
	for i := range 4 {
		k := mlKey(c.T, mldsa.MLDSA65())
		keys = append(keys, k)
		key := k.PublicKey().Bytes()
		owners = append(owners, sum(key)...)
		part = append(part, append([]byte{byte(i)}, key...))
		sigs = append(sigs, mlSign(c.T, k, id, pay))
	}
	key, sig := part[0][1:], sigs[0]
	c.want("Hybrid", true, id, sig, key, edSig, edKey)
	c.want("Hybrid", false, id, other(sig), key, edSig, edKey)
	c.want("Hybrid", false, id, sig, key, other(edSig), edKey)
	c.want("Hybrid", false, id, sig, key, ed25519.Sign(ed, id), edKey)
	c.want("Hybrid", false, id, sig, key, edSig, []byte(ed25519.NewKeyFromSeed(random(32)).Public().(ed25519.PublicKey)))
	for _, bad := range [][]byte{edKey[:31], longer(edKey)} {
		c.want("Hybrid", refusal("Ed25519 widths"), id, sig, key, edSig, bad)
	}
	for _, bad := range [][]byte{edSig[:63], longer(edSig)} {
		c.want("Hybrid", refusal("Ed25519 widths"), id, sig, key, bad, edKey)
	}

	quorum := func(want any, owners []byte, m uint64, args ...[]byte) {
		c.Helper()
		all := []any{id, owners, m}
		for i := range 6 {
			if i < len(args) {
				all = append(all, args[i])
			} else {
				all = append(all, []byte{})
			}
		}
		c.want("Quorum65", want, all...)
	}
	quorum(true, owners, 1, part[3], sigs[3])
	quorum(true, owners, 2, part[3], sigs[3], part[0], sigs[0])
	quorum(true, owners, 3, part[3], sigs[3], part[0], sigs[0], part[2], sigs[2])
	quorum(true, owners[:32], 1, part[0], sigs[0])
	for i := 2; i < 6; i++ { // more than was asked for
		args := [][]byte{part[3], sigs[3], {}, {}, {}, {}}
		args[i] = []byte{1}
		quorum(false, owners, 1, args...)
		if i > 3 {
			args[2], args[3] = part[0], sigs[0]
			quorum(false, owners, 2, args...)
		}
	}
	quorum(refusal("quorum"), owners, 0, part[3], sigs[3], part[0], sigs[0], part[2], sigs[2])
	quorum(refusal("quorum"), owners, 4, part[3], sigs[3], part[0], sigs[0], part[2], sigs[2])
	quorum(refusal("quorum"), owners[:32], 2, part[0], sigs[0], part[0], sigs[0])
	quorum(refusal("quorum"), []byte{}, 1, part[0], sigs[0])
	quorum(refusal("quorum"), longer(owners), 1, part[0], sigs[0])
	// One owner counts once, in any two places.
	quorum(refusal("duplicate owner"), owners, 2, part[3], sigs[3], part[3], sigs[3])
	quorum(refusal("duplicate owner"), owners, 3, part[3], sigs[3], part[3], sigs[3], part[0], sigs[0])
	quorum(false, owners, 3, part[3], sigs[3], part[0], sigs[0], part[3], sigs[3])
	quorum(false, owners, 3, part[3], sigs[3], part[0], sigs[0], part[0], sigs[0])
	quorum(refusal("indexed key"), owners, 1, part[0][:1952], sigs[0])
	quorum(refusal("indexed key"), owners, 1, longer(part[0]), sigs[0])
	outside := append([]byte{4}, part[0][1:]...)
	quorum(refusal("owner index"), owners, 1, outside, sigs[0])
	// The key belongs to another place, or to nobody.
	quorum(refusal("owner signature"), owners, 1, append([]byte{1}, part[0][1:]...), sigs[0])
	stranger := mlKey(c.T, mldsa.MLDSA65())
	quorum(refusal("owner signature"), owners, 1, append([]byte{0}, stranger.PublicKey().Bytes()...), mlSign(c.T, stranger, id, pay))
	for i := range 3 { // each of the three signatures counts
		args := [][]byte{part[3], sigs[3], part[0], sigs[0], part[2], sigs[2]}
		args[2*i+1] = other(args[2*i+1])
		quorum(refusal("owner signature"), owners, 3, args...)
	}

	genesis, sender, digest := c.genesis(), c.from.Address[:], random(32)
	payload := func(genesis []byte, app uint64, sender []byte, nonce uint64, digest []byte) []byte {
		return bytes.Join([][]byte{genesis, be64(app), sender, be64(nonce), digest}, nil)
	}
	sig = mlSign(c.T, keys[0], payload(genesis, 77, sender, 5, digest), act)
	c.want("Action65", true, uint64(77), uint64(5), digest, sig, key)
	c.want("Action65", false, uint64(78), uint64(5), digest, sig, key)
	c.want("Action65", false, uint64(77), uint64(6), digest, sig, key)
	c.want("Action65", false, uint64(77), uint64(5), other(digest), sig, key)
	c.want("Action65", false, uint64(77), uint64(5), digest, other(sig), key)
	c.want("Action65", false, uint64(77), uint64(5), digest, sig, part[1][1:])
	for _, bad := range [][]byte{payload(random(32), 77, sender, 5, digest), payload(genesis, 77, random(32), 5, digest)} {
		c.want("Action65", false, uint64(77), uint64(5), digest, mlSign(c.T, keys[0], bad, act), key)
	}
	c.want("Action65", false, uint64(77), uint64(5), digest, mlSign(c.T, keys[0], payload(genesis, 77, sender, 5, digest), pay), key)
	for _, digest := range [][]byte{digest[:31], longer(digest)} {
		c.want("Action65", refusal("action widths"), uint64(77), uint64(5), digest, mlSign(c.T, keys[0], payload(genesis, 77, sender, 5, digest), act), key)
	}
	c.want("Action65", refusal("action widths"), uint64(77), uint64(5), digest, longer(sig), key)
	c.want("Action65", refusal("action widths"), uint64(77), uint64(5), digest, sig, longer(key))
}

func (c *library) reedsolomon() {
	const p = cryptolab.Prime31
	for i := range 6 {
		data := residues(4)
		if i == 0 {
			data = bytes.Repeat(be32(p-1), 4)
		}
		code, _ := cryptolab.EncodeRS31(data)
		c.want("Encode", code, data)
		for _, from := range [][4]uint64{{5, 6, 7, 8}, {8, 1, 6, 3}, {1, 2, 3, 4}} {
			var points []byte
			for _, j := range from {
				points = append(append(points, be32(j)...), code[4*j-4:4*j]...)
			}
			for index := range uint64(8) {
				c.want("Recover", uint64(binary.BigEndian.Uint32(code[4*index:])), points, index+1)
			}
			c.want("Recover", refusal("recovery input"), points, uint64(0))
			c.want("Recover", refusal("recovery input"), points, uint64(9))
			c.want("Recover", refusal("recovery input"), points[:24], uint64(2))
			c.want("Recover", refusal("recovery input"), append(bytes.Clone(points), random(8)...), uint64(2))
			for at := 0; at < 32; at += 8 {
				for _, x := range []uint64{0, 9} {
					bad := bytes.Clone(points)
					copy(bad[at:], be32(x))
					c.want("Recover", refusal("symbol index"), bad, uint64(2))
				}
			}
			copy(points[24:], points[:4])
			c.want("Recover", refusal("noninvertible"), points, uint64(2))
		}
	}
	for _, size := range []int{12, 17, 20} {
		c.want("Encode", refusal("four symbols"), residues(5)[:size])
	}
	for at := 0; at < 16; at += 4 {
		for _, v := range []uint64{p, math.MaxUint32} {
			data := residues(4)
			copy(data[at:], be32(v))
			c.want("Encode", refusal("symbol"), data)
		}
	}
}

func (c *library) sampler() {
	lanes := func(v ...uint64) (b []byte) {
		for _, x := range v {
			b = append(b, be64(x)...)
		}
		return b
	}
	// A lane below 2^64 mod bound is discarded, the first other one counts.
	const large = uint64(1)<<63 + 1
	for _, row := range []struct{ bound, last uint64 }{{10, 5}, {large, large - 3}, {3, 0}, {math.MaxUint64, 0}} {
		x := row.last + 1 + binary.BigEndian.Uint64(random(8))%1000
		for at := range 5 {
			draw := []uint64{row.last, row.last, row.last, row.last, x}
			copy(draw[at:], []uint64{x, 0, x + 1, 1, x})
			b := lanes(draw[:4]...)
			want, _ := cryptolab.Sample([32]byte(b), row.bound)
			if (at == 4) != (want == row.bound) {
				c.Fatal("the lanes of the test are wrong")
			}
			c.want("Uniform", want, b, row.bound)
		}
	}
	c.want("Uniform", uint64(5), lanes(15, 0, 0, 0), uint64(10))
	for _, bound := range []uint64{1, 2, 1 << 63} { // nothing is discarded
		c.want("Uniform", uint64(0), make([]byte, 32), bound)
	}
	c.want("Uniform", refusal("sample input"), make([]byte, 32), uint64(0))
	for _, size := range []int{24, 31, 33, 40} {
		c.want("Uniform", refusal("sample input"), bytes.Repeat([]byte{99}, size), uint64(10))
	}

	for _, weights := range [][]uint64{{6, 0, 4}, {0, 0, 5, 5}, {10}, {1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}} {
		table, _ := cryptolab.Cumulative(weights)
		for x := range uint64(10) {
			draw := lanes(20+x, 0, 0, 0)
			want, ok := cryptolab.SampleWeighted([32]byte(draw), weights)
			if !ok {
				c.Fatal("the draw of the test is wrong")
			}
			c.want("Weighted", want, draw, table)
		}
		c.want("Weighted", uint64(len(weights)), make([]byte, 32), table) // exhausted
	}
	draw := lanes(29, 0, 0, 0)
	c.want("Weighted", refusal("weight table"), draw, []byte{})
	c.want("Weighted", refusal("weight table"), draw, lanes(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17))
	c.want("Weighted", refusal("weight table"), draw, append(make([]byte, 4), lanes(10)...))
	c.want("Weighted", refusal("weights out of order"), draw, lanes(6, 5, 10))
	c.want("Weighted", refusal("weights out of order"), draw, lanes(3, 11, 10))
	c.want("Weighted", refusal("sample input"), draw, lanes(6, 0))
	c.want("Weighted", refusal("sample input"), draw[:24], lanes(6, 10))
}

// gap is a root of random siblings with two neighbours below it. It takes any
// depth and index, also those that the package refuses.
func gap(depth, index, left, right uint64) (root, path []byte) {
	a, b := sum(be32(4), be64(left)), sum(be32(4), be64(right))
	for ; index%2 == 1 && depth > 0; index, depth = index/2, depth-1 {
		pair := random(64)
		a, b = sum(be32(5), pair[:32], a), sum(be32(5), b, pair[32:])
		path = append(path, pair...)
	}
	rest := random(32 * int(max(depth, 1)-1))
	return climb(sum(be32(5), a, b), index/2, rest), append(path, rest...)
}

func (c *library) sortedset() {
	values := make([]uint64, 256)
	for i := range values {
		values[i] = 10 * uint64(i+1)
	}
	tree := must[*cryptolab.Tree](c.T)(cryptolab.NewSet(values))
	top := tree.Root()
	root := top[:]
	path := func(i uint64) []byte { p, _ := tree.Path(i); return p }
	const d = uint64(8)
	for _, i := range []uint64{0, 85, 170, 255} {
		c.want("Contains", true, root, d, i, 10*(i+1), path(i))
		c.want("Contains", false, root, d, i, 10*(i+1)+1, path(i))
		c.want("Contains", false, root, d, i^1, 10*(i+1), path(i))
		c.want("Contains", false, other(root), d, i, 10*(i+1), path(i))
	}
	c.want("Contains", refusal("wrong tree depth"), root, uint64(12), uint64(0), uint64(10), path(0))

	absent := func(want any, index, value, left, right uint64, a, b []byte) {
		c.Helper()
		c.want("Absent", want, root, d, index, value, left, right, a, b)
	}
	none := []byte{}
	for _, i := range []uint64{0, 85, 170, 254} {
		l := 10 * (i + 1)
		absent(true, i, l+1, l, l+10, path(i), path(i+1))
		absent(true, i, l+9, l, l+10, path(i), path(i+1))
		absent(false, i, l, l, l+10, path(i), path(i+1)) // a member
		absent(false, i, l+10, l, l+10, path(i), path(i+1))
		absent(false, i, l+11, l, l+10, path(i), path(i+1))
		absent(false, i, l+1, l+0, l+11, path(i), path(i+1)) // a neighbour that is not there
		absent(false, i, l+1, l-1, l+10, path(i), path(i+1))
	}
	absent(false, 3, 45, 40, 60, path(3), path(5)) // 50 lies between
	absent(false, 3, 45, 40, 60, path(3), path(4))
	absent(true, 0, 9, 0, 10, none, path(0))
	absent(false, 0, 10, 0, 10, none, path(0))
	absent(false, 0, 11, 0, 10, none, path(0))
	absent(false, 0, 9, 0, 11, none, path(0))
	absent(false, 1, 9, 0, 10, none, path(0))
	absent(false, 0, 15, 0, 20, none, path(1)) // the second value is no lower end
	absent(false, 1, 15, 0, 20, none, path(1))
	absent(true, 255, 2561, 2560, 0, path(255), none)
	absent(false, 255, 2560, 2560, 0, path(255), none)
	absent(false, 255, 2559, 2560, 0, path(255), none)
	absent(false, 255, 2561, 2559, 0, path(255), none)
	absent(false, 254, 2555, 2550, 0, path(254), none) // the last but one is no upper end
	c.want("Absent", refusal("tree depth"), root, uint64(21), uint64(3), uint64(41), uint64(40), uint64(50), path(3), path(4))

	for _, depth := range []uint64{8, 12, 16, 20} {
		for _, index := range []uint64{0, 0x55555, 0xaaaaa, 0x33333, 0x7ffff, 0xffffe} {
			index &= 1<<depth - 1
			if index == 1<<depth-1 {
				index /= 2
			}
			root, path := gap(depth, index, 40, 50)
			if !cryptolab.VerifyGap([32]byte(root), depth, index, 41, 40, 50, path) {
				c.Fatal("the gap of the test is wrong")
			}
			for value, want := range map[uint64]bool{39: false, 40: false, 41: true, 49: true, 50: false, 51: false} {
				c.want("Gap", want, root, depth, index, value, uint64(40), uint64(50), path)
			}
			c.want("Gap", false, other(root), depth, index, uint64(45), uint64(40), uint64(50), path)
			c.want("Gap", false, root, depth, index, uint64(45), uint64(41), uint64(50), path)
			c.want("Gap", false, root, depth, index, uint64(45), uint64(40), uint64(51), path)
			// The steps look at the low bits, so a gap would have several numbers.
			c.want("Gap", refusal("gap index"), root, depth, index+1<<depth, uint64(45), uint64(40), uint64(50), path)
			c.want("Gap", refusal("gap width"), root, depth, index, uint64(45), uint64(40), uint64(50), path[32:])
			c.want("Gap", refusal("gap width"), root, depth, index, uint64(45), uint64(40), uint64(50), append(bytes.Clone(path), random(32)...))
		}
		root, path := gap(depth, 1<<depth-1, 40, 50) // the last value has no right neighbour
		c.want("Gap", refusal("gap index"), root, depth, uint64(1)<<depth-1, uint64(45), uint64(40), uint64(50), path)
	}
	for _, depth := range []uint64{4, 9, 24} {
		root, path := gap(depth, 2, 40, 50)
		c.want("Gap", refusal("tree depth"), root, depth, uint64(2), uint64(45), uint64(40), uint64(50), path)
	}
}

func (c *library) transparency() {
	var l cryptolab.Log
	entry := func(i uint64) []byte { return bytes.Repeat(be64(i), int(i%3)) }
	roots := [][]byte{nil}
	grow := func(size uint64) []byte {
		for l.Size() < size {
			if err := l.Append(entry(l.Size())); err != nil {
				c.Fatal(err)
			}
			r := must[[32]byte](c.T)(l.Root())
			roots = append(roots, r[:])
		}
		return roots[size]
	}
	for size := uint64(1); size <= 13; size++ {
		root := grow(size)
		for i := range size {
			path := must[[]byte](c.T)(l.Inclusion(i))
			c.want("Includes", true, root, size, i, entry(i), path)
			c.want("Includes", false, other(root), size, i, entry(i), path)
			c.want("Includes", false, root, size, i, longer(entry(i)), path)
			c.want("Includes", false, root, size, i, entry(i), append(bytes.Clone(path), random(32)...))
			old := i + 1
			path = must[[]byte](c.T)(l.Consistency(old))
			c.want("Consistent", true, roots[old], root, old, size, path)
			// Every check of a root on its own: a changed old one must not pass
			// with a good new one, nor the reverse.
			c.want("Consistent", false, other(roots[old]), root, old, size, path)
			c.want("Consistent", false, roots[old], other(root), old, size, path)
			c.want("Consistent", false, roots[old], root, old, size, append(bytes.Clone(path), random(32)...))
		}
	}
	root := roots[13]
	path := must[[]byte](c.T)(l.Inclusion(4))
	c.want("Includes", refusal("log input"), root[:31], uint64(13), uint64(4), entry(4), path)
	c.want("Includes", refusal("log input"), root, uint64(13), uint64(13), entry(4), path)
	c.want("Includes", refusal("inclusion path"), root, uint64(13), uint64(4), entry(4), longer(path))
	c.want("Includes", refusal("inclusion path"), root, uint64(13), uint64(4), entry(4), random(672))
	for size, want := range map[int]any{1024: true, 1025: refusal("log input")} { // a log of one entry
		e := random(size)
		c.want("Includes", want, sum([]byte{0}, e), uint64(1), uint64(0), e, []byte{})
	}
	path = must[[]byte](c.T)(l.Consistency(5))
	c.want("Consistent", refusal("log roots"), roots[5][:31], root, uint64(5), uint64(13), path)
	c.want("Consistent", refusal("log roots"), roots[5], root[:31], uint64(5), uint64(13), path)
	c.want("Consistent", refusal("consistency path"), roots[5], root, uint64(5), uint64(13), longer(path))
	c.want("Consistent", refusal("consistency path"), roots[5], root, uint64(5), uint64(13), random(704))
	c.want("Consistent", refusal("log sizes"), roots[5], root, uint64(0), uint64(13), path)
	c.want("Consistent", refusal("log sizes"), root, roots[5], uint64(13), uint64(5), path)

	// The largest log has 20 levels. Any siblings make a full one.
	const size = uint64(cryptolab.MaxLogSize)
	node := func(a, b []byte) []byte { return sum([]byte{1}, a, b) }
	for _, index := range []uint64{0, 0x55555, 0xaaaaa, size - 1} {
		path := random(640)
		h := sum([]byte{0}, []byte("x"))
		for i := range 20 {
			if s := path[32*i:][:32]; index>>i&1 == 0 {
				h = node(h, s)
			} else {
				h = node(s, h)
			}
		}
		c.want("Includes", true, h, size, index, []byte("x"), path)
	}
	// One more entry stands alone at the right of a full log.
	single := sum([]byte{0}, []byte("x"))
	full := random(32)
	c.want("Includes", refusal("log input"), node(full, single), size+1, size, []byte("x"), full)
	// Size - 1 to size: the last entry, then the left parts.
	path = random(672)
	a, b := path[:32], node(path[:32], path[32:64])
	for i := 2; i < 21; i++ {
		a, b = node(path[32*i:][:32], a), node(path[32*i:][:32], b)
	}
	if !cryptolab.VerifyConsistency([32]byte(a), [32]byte(b), size-1, size, path) {
		c.Fatal("the proof of the test is wrong")
	}
	c.want("Consistent", true, a, b, size-1, size, path)
	c.want("Consistent", refusal("log sizes"), a, node(a, single), size, size+1, single)
}

func (c *library) lottery() {
	const lead = 16 // of the package
	type account = crypto.Account
	ctx := context.Background()
	n := c.Node
	alice, bob, guest, idle := n.Account(c.T, 100_000_000), n.Account(c.T, 100_000_000), n.Account(c.T, 100_000_000), n.Account(c.T, 100_000_000)
	const top = math.MaxUint64
	for _, row := range []struct {
		score, num, den uint64
		want            any
	}{
		{0, 0, 1, false}, {top, 1, 1, true}, {1 << 63, 1, 2, false}, {1<<63 - 1, 1, 2, true}, {top, top - 1, top, false},
		{0, 1, top, true}, {2, 1, top, false}, {1 << 62, 1, 3, true}, {1<<63 + 1, 2, 3, true},
		{0, 0, 0, refusal("invalid probability")}, {0, 3, 2, refusal("invalid probability")},
	} {
		c.want("Wins", row.want, row.score, row.num, row.den)
	}

	const slots = 40
	program := c.App
	round := func() uint64 { return n.Round(c.T) + 1 } // of the next call
	send := func(function string, p transaction.AddMethodCallParams) {
		c.Helper()
		if _, err := c.Send(p); err != nil {
			c.wrong(function, "%v", err)
		}
	}
	optin := func(from account, function string, args ...any) transaction.AddMethodCallParams {
		c.from = from
		p := c.params(function, args...)
		p.OnComplete = types.OptInOC
		return p
	}
	r := round()
	c.want("Configure", refusal("insufficient lead"), r+lead, uint64(slots), uint64(1), uint64(2))
	c.want("Configure", nil, r+lead+1, uint64(slots), uint64(1), uint64(2))
	c.want("Configure", nil, r+lead+1, top-(r+lead+1), uint64(1), uint64(1))
	c.want("Configure", refusal("invalid slot count"), r+lead+1, top-(r+lead), uint64(1), uint64(2))
	c.want("Configure", refusal("invalid slot count"), r+lead+1, uint64(0), uint64(1), uint64(2))
	c.want("Configure", refusal("invalid probability"), r+lead+1, uint64(slots), uint64(0), uint64(0))
	c.want("Configure", refusal("invalid probability"), r+lead+1, uint64(slots), uint64(3), uint64(2))

	// Two applications with one schedule: linear chains and a tree of chains.
	first := r + lead + 20
	apps := []*tealtest.App{program, must[*tealtest.App](c.T)(n.Create(c.Contract, c.from, "create"))}
	chains := cryptolab.NewChains([32]byte{3})
	var chain [slots + 2][32]byte // one opening too many
	cryptolab.Fill(chain[:], [32]byte{4})
	heads := [][32]byte{chain[0], chains.Root()}
	state := func(function string, who account, anchor, head [32]byte, last uint64) {
		c.Helper()
		a, _ := c.Local(c.T, who.Address, "lot.anchor").([]byte)
		h, _ := c.Local(c.T, who.Address, "lot.head").([]byte)
		if l := c.Local(c.T, who.Address, "lot.last"); !bytes.Equal(a, anchor[:]) || !bytes.Equal(h, head[:]) || l != last {
			c.wrong(function, "state %x %x %v, want %x %x %d", a, h, l, anchor, head, last)
		}
	}
	for i, app := range apps {
		c.App = app
		send("Configure", c.params("Configure", first, uint64(slots), uint64(1), uint64(2)))
		for key, want := range map[string]uint64{"lot.first": first, "lot.count": slots, "lot.num": 1, "lot.den": 2} {
			if got := c.Global(c.T, key); got != want {
				c.wrong("Configure", "%s is %v, want %d", key, got, want)
			}
		}
		c.want("Configure", refusal("already configured"), first, uint64(slots), uint64(1), uint64(2))
		for _, who := range []account{alice, bob} {
			send("Join", optin(who, "join", heads[i]))
			state("Join", who, heads[i], heads[i], 0)
		}
		c.wants("Join", refusal("already registered"), c.params("rejoin", [32]byte{1}))
		send("enter", optin(idle, "enter"))
	}
	if round() > first-lead {
		c.Fatal("the test registers too late")
	}
	for round() < first-lead {
		n.Pay(c.T, guest.Address, 1)
	}
	c.wants("Join", nil, optin(guest, "join", heads[0]))
	n.Pay(c.T, guest.Address, 1)
	c.wants("Join", refusal("registration closed"), optin(guest, "join", heads[0]))
	for round() <= first+slots+1 {
		n.Pay(c.T, guest.Address, 1)
	}

	genesis := [32]byte(c.genesis())
	outcome := func(who account, head [32]byte, slot uint64, proof [32]byte) bool {
		c.Helper()
		block := must[types.Block](c.T)(n.Algod.Block(first + slot - 1).Do(ctx))
		draw := cryptolab.Draw{GenesisHash: genesis, AppID: c.ID, Player: who.Address, Head: head, Slot: slot, Round: first + slot - 1, Seed: block.Seed}
		return cryptolab.Wins(draw.Score(proof), 1, 2)
	}
	open := func(slot uint64) (link [32]byte, path []byte) {
		link, p, _ := chains.Open(slot)
		return link, p[:]
	}

	c.App, c.from, c.first = apps[0], alice, first+slots
	for slot := range uint64(16) {
		slot++
		c.want("Reveal", outcome(alice, chain[0], slot, chain[slot]), slot, chain[slot])
		c.want("Reveal", refusal("bad opening"), slot, chain[slot-1])
	}
	for _, f := range []string{"Reveal", "Forfeit"} {
		c.want(f, refusal("invalid or spent slot"), uint64(0), chain[0])
		c.want(f, refusal("invalid or spent slot"), uint64(slots+1), chain[slots])
		c.want(f, refusal("checkpoint required"), uint64(17), chain[17])
		c.want(f, refusal("bad opening"), uint64(3), chain[4])
		c.first = first + 2 // the seed of slot 3 is in this round
		c.want(f, refusal("too early"), uint64(3), chain[3])
		c.first = first + slots
		for _, who := range []account{guest, idle} {
			c.from = who
			c.want(f, refusal("not registered"), uint64(3), chain[3])
		}
		c.from = alice
	}
	c.first = first + 3
	c.want("Reveal", outcome(alice, chain[0], 3, chain[3]), uint64(3), chain[3])
	c.want("Forfeit", nil, uint64(3), chain[3])
	c.first = first + slots
	c.want("Forfeit", nil, uint64(16), chain[16])
	c.from = bob
	send("Forfeit", c.params("Forfeit", uint64(5), chain[5]))
	state("Forfeit", bob, chain[5], chain[0], 5)
	c.want("Forfeit", refusal("invalid or spent slot"), uint64(5), chain[5])
	c.from = alice
	send("Reveal", c.params("Reveal", uint64(16), chain[16]))
	state("Reveal", alice, chain[16], chain[0], 16)
	c.want("Reveal", refusal("invalid or spent slot"), uint64(16), chain[16])
	c.want("Reveal", refusal("invalid or spent slot"), uint64(15), chain[15])
	c.want("Reveal", refusal("checkpoint required"), uint64(33), chain[33])
	for slot := uint64(17); slot <= 32; slot++ {
		c.want("Reveal", outcome(alice, chain[0], slot, chain[slot]), slot, chain[slot])
	}
	send("Reveal", c.params("Reveal", uint64(32), chain[32]))
	c.want("Reveal", outcome(alice, chain[0], slots, chain[slots]), uint64(slots), chain[slots])
	c.want("Forfeit", nil, uint64(slots), chain[slots])
	c.first = first + slots + 1 // now only the count refuses one more slot
	c.want("Reveal", refusal("invalid or spent slot"), uint64(slots+1), chain[slots+1])
	c.want("Forfeit", refusal("invalid or spent slot"), uint64(slots+1), chain[slots+1])

	c.App = apps[1]
	for slot := range uint64(slots) {
		slot++
		link, path := open(slot)
		c.want("RevealTree", outcome(alice, chains.Root(), slot, link), slot, link, path)
	}
	link, path := open(3)
	c.want("RevealTree", refusal("bad opening"), uint64(3), chain[3], path)
	c.want("RevealTree", refusal("bad opening"), uint64(4), link, path)
	last, lastPath := open(slots + 1)
	c.first = first + slots + 1
	c.want("RevealTree", refusal("invalid or spent slot"), uint64(slots+1), last, lastPath)
	c.want("RevealTree", refusal("invalid or spent slot"), uint64(0), link, path)
	c.first = first + 2
	c.want("RevealTree", refusal("too early"), uint64(3), link, path)
	c.first = first + 3
	c.want("RevealTree", outcome(alice, chains.Root(), 3, link), uint64(3), link, path)
	c.first = first + slots
	for _, who := range []account{guest, idle} {
		c.from = who
		c.want("RevealTree", refusal("not registered"), uint64(3), link, path)
	}
	c.from = alice
	send("RevealTree", c.params("RevealTree", uint64(3), link, path))
	state("RevealTree", alice, heads[1], heads[1], 3)
	c.want("RevealTree", refusal("invalid or spent slot"), uint64(3), link, path)
	link, path = open(2)
	c.want("RevealTree", refusal("invalid or spent slot"), uint64(2), link, path)
}
