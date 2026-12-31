package ledger_test

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/AlgoNode/tealgo-cryptolab"
	"github.com/AlgoNode/tealgo/compiler"
	"github.com/AlgoNode/tealgo/tealtest"
	"github.com/algorand/go-algorand-sdk/v2/client/v2/common/models"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
)

// TestCryptoLabVersions gives the examples that build for AVM 13 the same calls
// under the rules of both versions. The answers have to be those of Go, and the
// costs those in the table of docs/CRYPTOLAB.md. The simulation has budget to
// spare, so no example buys any.
func TestCryptoLabVersions(t *testing.T) {
	page := string(must[[]byte](t)(os.ReadFile("../docs/CRYPTOLAB.md")))
	type row struct {
		what string
		args []any
		want any
	}
	type example struct {
		name, method string
		create       []any
		rows         []row
	}
	var all []example
	for _, depth := range []int{8, 12, 16, 20} {
		values := make([]uint64, 1<<depth)
		leaves := make([][]byte, 1<<depth)
		for i := range values {
			values[i], leaves[i] = uint64(2*i+1), bytes.Repeat([]byte{byte(i)}, 32)
		}
		tree := must[*cryptolab.Tree](t)(cryptolab.NewTree(leaves))
		last := uint64(1<<depth - 1)
		path, _ := tree.Path(0)
		end, _ := tree.Path(last)
		all = append(all, example{"member", "check", []any{tree.Root(), depth}, []row{
			{fmt.Sprintf("first leaf, depth %d", depth), []any{0, leaves[0], path}, true},
			{fmt.Sprintf("last leaf, depth %d", depth), []any{last, leaves[last], end}, true},
		}})
		set := must[*cryptolab.Tree](t)(cryptolab.NewSet(values))
		middle := uint64(1<<(depth-1) - 1)
		joint, _ := set.GapPath(middle)
		all = append(all, example{"gap", "gap", []any{set.Root(), depth}, []row{
			{fmt.Sprintf("gap across the root, depth %d", depth), []any{middle, 2*middle + 2, 2*middle + 1, 2*middle + 3, joint}, true},
		}})
		if depth == 8 {
			left, _ := set.Path(0)
			right, _ := set.Path(1)
			all = append(all,
				example{"set", "contains", []any{set.Root()}, []row{{"in the set", []any{1, 3, right}, true}}},
				example{"set", "absent", []any{set.Root()}, []row{{"not in the set", []any{0, 2, 1, 3, left, right}, true}}})
		}
	}
	table := cryptolab.NewTable([32]byte{1})
	pk := table.PublicKey()
	proof, _ := table.Open(1<<20 - 1)
	out, _ := cryptolab.Verify20(pk, 1<<20-1, []byte("fixture"), proof[:])
	link := [32]byte{9}
	anchor, _ := cryptolab.Advance(link, 16)
	weights := make([]uint64, 16)
	weights[0], weights[15] = 2, 8
	sums, _ := cryptolab.Cumulative(weights)
	draw := [32]byte{31: 9}
	pick, _ := cryptolab.SampleWeighted(draw, weights)
	value := bytes.Repeat([]byte{42}, 1024)
	sealed, _ := cryptolab.Commit([32]byte{1}, [32]byte{2}, value)
	var l cryptolab.Log
	for i := range 64 {
		if err := l.Append([]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	root, inside := must[[32]byte](t)(l.Root()), must[[]byte](t)(l.Inclusion(63))
	key := must[[]byte](t)(hkdf.Key(sha256.New, []byte("key"), []byte("salt"), "info", 128))
	lms := strings.Fields(string(must[[]byte](t)(os.ReadFile("testdata/lms.txt"))))
	decode := func(i int) []byte { return must[[]byte](t)(hex.DecodeString(lms[i])) }
	all = append(all,
		example{"table", "verify", []any{pk}, []row{{"last slot", []any{1<<20 - 1, []byte("fixture"), proof}, out[:]}}},
		example{"checkpoint", "advance", []any{anchor}, []row{{"advance by 16", []any{16, link}, nil}}},
		example{"sample", "weighted", nil, []row{{"16 weights", []any{draw, sums}, pick}}},
		example{"opening", "reveal", []any{[32]byte{1}, sealed}, []row{{"1,024 bytes", []any{[32]byte{2}, value}, nil}}},
		example{"auditlog", "includes", []any{64, root}, []row{{"last of 64 entries", []any{63, []byte{63}, inside}, true}}},
		example{"derive", "derive", nil, []row{{"128 bytes", []any{[]byte("salt"), []byte("key"), []byte("info"), 128}, key}}},
		example{"lms", "verify", []any{decode(0)}, []row{{"RFC 8554 A.2", []any{decode(1), decode(2)}, true}}},
	)
	costs := map[string][]string{}
	for i, version := range []int{13, 14} {
		n := tealtest.StartAVM(t, version)
		from := n.Account(t, 200_000_000)
		for _, e := range all {
			a := must[*tealtest.App](t)(n.Create(tealtest.BuildWith(t, labDir+e.name+".go", compiler.Options{AVM: version}), from, "create", e.create...))
			for _, r := range e.rows {
				p := must[transaction.AddMethodCallParams](t)(a.Params(from, e.method, r.args...))
				p.SuggestedParams.Fee = 100_000 // long arguments cost more
				var g transaction.AtomicTransactionComposer
				if err := tealtest.Add(&g, p); err != nil {
					t.Fatal(err)
				}
				s := must[transaction.SimulateResult](t)(g.Simulate(context.Background(), n.Algod, models.SimulateRequest{ExtraOpcodeBudget: 60_000}))
				group := s.SimulateResponse.TxnGroups[0]
				if group.FailureMessage != "" {
					t.Fatalf("AVM %d, %s, %s: %s", version, e.name, r.what, group.FailureMessage)
				}
				got := s.MethodResults[0].ReturnValue
				if want, ok := r.want.([]byte); ok {
					got, r.want = string(labBytes(t, got)), string(want)
				}
				if !reflect.DeepEqual(got, r.want) {
					t.Errorf("AVM %d, %s, %s: %v, want %v", version, e.name, r.what, got, r.want)
				}
				name := e.name + " | " + r.what
				costs[name] = append(costs[name], fmt.Sprint(group.AppBudgetConsumed))
				if i == 1 {
					if line := "| " + name + " | " + strings.Join(costs[name], " | ") + " |\n"; !strings.Contains(page, line) {
						t.Errorf("docs/CRYPTOLAB.md has no row %s", line)
					}
				}
			}
		}
	}
}
