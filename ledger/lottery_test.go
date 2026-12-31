package ledger_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/AlgoNode/tealgo-cryptolab"
	"github.com/AlgoNode/tealgo/tealtest"
	"github.com/algorand/go-algorand-sdk/v2/client/v2/common/models"
	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// Each measurement is one signed call on an unmodified private AVM 14 ledger.
// No extra budget, unnamed resources or additional transactions.
func lotteryCost(t *testing.T, app *tealtest.App, p transaction.AddMethodCallParams, label string) uint64 {
	t.Helper()
	var g transaction.AtomicTransactionComposer
	if err := tealtest.Add(&g, p); err != nil {
		t.Fatal(err)
	}
	result := must[transaction.SimulateResult](t)(g.Simulate(context.Background(), app.Node.Algod, models.SimulateRequest{}))
	data := result.SimulateResponse.TxnGroups[0]
	if data.FailureMessage != "" || data.AppBudgetAdded != 700 || data.AppBudgetConsumed > 700 || len(data.TxnResults) != 1 {
		t.Fatalf("%s: %s (%d/%d)", label, data.FailureMessage, data.AppBudgetConsumed, data.AppBudgetAdded)
	}
	t.Logf("%s: %d / %d", label, data.AppBudgetConsumed, data.AppBudgetAdded)
	return data.AppBudgetConsumed
}

func TestLottery(t *testing.T) {
	n := tealtest.Start(t)
	c := tealtest.Build(t, labDir+"lottery.go", nil)
	t.Logf("AVM 14 approval %d bytes, clear %d", len(c.Files["approval.bin"]), len(c.Files["clear.bin"]))
	a, b, guest := n.Account(t, 100_000_000), n.Account(t, 100_000_000), n.Account(t, 10_000_000)
	ctx := context.Background()
	sp := must[types.SuggestedParams](t)(n.Algod.SuggestedParams().Do(ctx))
	first := uint64(sp.FirstRoundValid) + 32
	const slots = 40
	var alice, bob [slots + 1][32]byte
	cryptolab.Fill(alice[:], sha256.Sum256([]byte("public fixture A")))
	cryptolab.Fill(bob[:], sha256.Sum256([]byte("public fixture B")))
	app := &tealtest.App{Node: n, Contract: c}
	params := func(who crypto.Account, method string, args ...any) transaction.AddMethodCallParams {
		t.Helper()
		p := must[transaction.AddMethodCallParams](t)(app.Params(who, method, args...))
		if method == "join" {
			p.OnComplete = types.OptInOC
		}
		p.SuggestedParams.LastRoundValid = p.SuggestedParams.FirstRoundValid + 100
		return p
	}
	send := func(p transaction.AddMethodCallParams) any {
		t.Helper()
		return must[transaction.ABIMethodResult](t)(app.Send(p)).ReturnValue
	}
	reject := func(p transaction.AddMethodCallParams, reason string) {
		t.Helper()
		_, err := app.Send(p)
		var f *tealtest.Failure
		if !errors.As(err, &f) || reason != "" && f.Message != reason {
			t.Fatalf("%s: want failure %q, got %v", p.Method.Name, reason, err)
		}
	}
	reject(params(a, "create", first, slots, 1, 0), "invalid probability")
	reject(params(a, "create", first, slots, 3, 2), "invalid probability")
	reject(params(a, "create", first, 0, 1, 2), "invalid slot count")
	reject(params(a, "create", first, ^uint64(0), 1, 2), "invalid slot count")
	reject(params(a, "create", 1, slots, 1, 2), "insufficient lead")
	create := params(a, "create", first, slots, 1, 3)
	lotteryCost(t, app, create, "create")
	send(create)
	join := params(a, "join", alice[0])
	lotteryCost(t, app, join, "join")
	send(join)
	send(params(b, "join", bob[0]))
	reject(params(a, "reveal", 1, alice[1]), "too early")
	reject(params(b, "forfeit", 1, bob[1]), "too early")

	// Endpoints always lose or always win, even with a maximal denominator.
	var endpoints []*tealtest.App
	var exact [2][slots + 1][32]byte
	for j, num := range []uint64{0, ^uint64(0)} {
		cryptolab.Fill(exact[j][:], sha256.Sum256([]byte{byte(j)}))
		other := must[*tealtest.App](t)(n.Create(c, a, "create", first, slots, num, ^uint64(0)))
		p := must[transaction.AddMethodCallParams](t)(other.Params(a, "join", exact[j][0]))
		p.OnComplete = types.OptInOC
		must[transaction.ABIMethodResult](t)(other.Send(p))
		endpoints = append(endpoints, other)
	}
	for r := uint64(must[types.SuggestedParams](t)(n.Algod.SuggestedParams().Do(ctx)).FirstRoundValid); r < first+slots; r++ {
		n.Pay(t, guest.Address, 1)
	}
	reject(params(guest, "join", alice[0]), "registration closed")
	reject(params(guest, "reveal", 1, alice[1]), "not registered")
	reject(params(a, "reveal", 0, alice[0]), "invalid or spent slot")
	reject(params(a, "reveal", slots+1, alice[1]), "invalid or spent slot")
	reject(params(a, "reveal", 17, alice[17]), "checkpoint required")
	reject(params(a, "reveal", 1, bob[1]), "bad opening")
	reject(params(a, "forfeit", 1, alice[2]), "bad opening")
	method := params(a, "reveal", 1, alice[1]).Method
	selector := method.GetSelector()
	for _, size := range []int{31, 33} {
		reject(params(a, "", selector, binary.BigEndian.AppendUint64(nil, 1), make([]byte, size)), "")
	}
	// The block read must fail after advance, rolling back both local writes.
	stale := params(a, "reveal", 1, alice[1])
	stale.SuggestedParams.LastRoundValid = stale.SuggestedParams.FirstRoundValid + 1000
	reject(stale, "")
	check := func(who crypto.Account, chain [][32]byte, i uint64) {
		t.Helper()
		if app.Local(t, who.Address, "lot.last") != i ||
			!bytes.Equal(app.Local(t, who.Address, "lot.anchor").([]byte), chain[i][:]) ||
			!bytes.Equal(app.Local(t, who.Address, "lot.head").([]byte), chain[0][:]) {
			t.Fatal("wrong checkpoint", i)
		}
	}
	check(a, alice[:], 0)
	check(b, bob[:], 0)
	for j, other := range endpoints {
		p := must[transaction.AddMethodCallParams](t)(other.Params(a, "reveal", 1, exact[j][1]))
		p.SuggestedParams.LastRoundValid = p.SuggestedParams.FirstRoundValid + 100
		if got := must[transaction.ABIMethodResult](t)(other.Send(p)).ReturnValue; got != (j == 1) {
			t.Fatalf("endpoint %d: %v", j, got)
		}
	}
	reveal := func(who crypto.Account, chain [][32]byte, i uint64) uint64 {
		t.Helper()
		prev := app.Local(t, who.Address, "lot.last").(uint64)
		p := params(who, "reveal", i, chain[i])
		cost := lotteryCost(t, app, p, fmt.Sprintf("reveal slot %d gap %d", i, i-prev))
		got := send(p)
		round := first + i - 1
		block := must[types.Block](t)(n.Algod.Block(round).Do(ctx))
		draw := cryptolab.Draw{GenesisHash: [32]byte(sp.GenesisHash), AppID: app.ID, Player: who.Address, Head: chain[0], Slot: i, Round: round, Seed: block.Seed}
		score := draw.Score(chain[i])
		// Independent arbitrary-precision comparison, including the low product word.
		want := new(big.Int).Mul(new(big.Int).SetUint64(score), big.NewInt(3)).BitLen() <= 64
		if got != want {
			t.Fatalf("slot %d score %d: got %v want %v", i, score, got, want)
		}
		check(who, chain, i)
		return cost
	}
	one := reveal(a, alice[:], 1)
	check(b, bob[:], 0)
	reject(params(a, "reveal", 1, alice[1]), "invalid or spent slot")
	sixteen := reveal(b, bob[:], 16)
	reject(params(b, "reveal", 15, bob[15]), "invalid or spent slot")
	if reveal(b, bob[:], 17) != one || sixteen <= one {
		t.Fatal("hash work must follow the gap")
	}
	reveal(a, alice[:], 5)
	reveal(a, alice[:], 13)
	p := params(a, "forfeit", 29, alice[29])
	p.SuggestedParams.LastRoundValid = p.SuggestedParams.FirstRoundValid + 1000 // seed out of the window
	lotteryCost(t, app, p, "forfeit gap 16")
	send(p)
	check(a, alice[:], 29)
	reject(params(a, "reveal", 29, alice[29]), "invalid or spent slot")
	reject(params(a, "reveal", 30, alice[31]), "bad opening")
	check(a, alice[:], 29)
	if reveal(a, alice[:], 30) != one {
		t.Fatal("forfeit failed to shorten the next opening")
	}
	check(b, bob[:], 17)
	reveal(a, alice[:], slots)
	reject(params(a, "reveal", slots, alice[slots]), "invalid or spent slot")
	p = params(a, "")
	p.OnComplete = types.ClearStateOC
	send(p)
	reject(params(a, "join", alice[0]), "registration closed")
	reject(params(a, "reveal", 31, alice[31]), "not registered")
}
