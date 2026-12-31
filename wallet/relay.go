package wallet

import (
	"bytes"
	"crypto"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"regexp"
	"strconv"

	"github.com/AlgoNode/tealgo/compiler"
	"github.com/algorand/go-algorand-sdk/v2/abi"
	algo "github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

//go:embed testdata/relay.go
var relaySource []byte

// RelayedCall is all that a caller of Relay can choose. The payment goes to the
// account of App and pays for one call of Method(payment, Slot, Value) there.
type RelayedCall struct {
	GenesisID   string
	App         uint64
	Method      string // a signature with the arguments (pay,uint64,byte[])
	Slot        uint64
	Value       [32]byte
	Amount      uint64 // microAlgos
	First, Last uint64 // valid rounds of both transactions
}

// Relayed is a group of a payment and one call that Relay has built. Its public
// methods never take a transaction, so no other group can be signed.
type Relayed struct {
	w     *Wallet
	call  RelayedCall
	group [2]types.Transaction
	relay []byte
}

var (
	relayMethod  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}\(pay,uint64,byte\[\]\)[a-z0-9\[\]]+$`)
	relayNetwork = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	errNoRelayed = errors.New("wallet: missing relayed payment")
)

// RelayProgram compiles the public LogicSig that sends the call, and gives its
// address. It allows a zero-fee NoOp call of method in app with this value,
// behind a payment of payer. It holds nothing and needs no key.
func RelayProgram(app uint64, payer types.Address, method string, value [32]byte) ([]byte, types.Address, error) {
	if app == 0 || payer == (types.Address{}) || !relayMethod.MatchString(method) {
		return nil, types.Address{}, errors.New("wallet: relay needs an app, a payer and a method (pay,uint64,byte[])")
	}
	m, err := abi.MethodFromSignature(method)
	if err != nil {
		return nil, types.Address{}, err
	}
	art, err := compiler.BuildWith("relay.go", relaySource, compiler.Options{AVM: 14, Templates: map[string]string{
		"APP":    strconv.FormatUint(app, 10),
		"PAYER":  literal(payer[:]),
		"METHOD": literal(m.GetSelector()),
		"VALUE":  literal(value[:]),
	}})
	if err != nil {
		return nil, types.Address{}, fmt.Errorf("wallet: compile relay: %w", err)
	}
	if notes := art.Notes(); len(notes) > 0 {
		return nil, types.Address{}, fmt.Errorf("wallet: %s", notes[0])
	}
	program := art.Files["program.bin"]
	account, err := algo.MakeLogicSigAccountEscrowChecked(program, nil)
	if err != nil {
		return nil, types.Address{}, err
	}
	addr, err := account.Address()
	return program, addr, err
}

// Relay builds a payment to the account of an application together with one
// zero-fee call of it. It takes no transaction: network, sender, receiver, relay
// and fee come from the wallet and the application ID. The signature of the
// payment covers the group and so the call. What the call does is up to the
// application. Review that and Summary before signing. Quorum is unsupported.
func (w *Wallet) Relay(c RelayedCall) (*Relayed, error) {
	if w == nil || len(w.program) == 0 || w.quorum {
		return nil, errors.New("wallet: relay needs a pay44, pay65 or hybrid policy")
	}
	if !relayNetwork.MatchString(c.GenesisID) || c.Amount == 0 || c.First == 0 {
		return nil, errors.New("wallet: relay needs a network ID, an amount and a first valid round")
	}
	relay, caller, err := RelayProgram(c.App, w.address, c.Method, c.Value)
	if err != nil {
		return nil, err
	}
	header := types.Header{
		GenesisID: c.GenesisID, GenesisHash: w.genesis,
		FirstValid: types.Round(c.First), LastValid: types.Round(c.Last),
	}
	pay := types.Transaction{Type: types.PaymentTx, Header: header}
	pay.Sender, pay.Fee = w.address, w.minimumFee(2, len(relay))
	pay.Receiver, pay.Amount = algo.GetApplicationAddress(c.App), types.MicroAlgos(c.Amount)
	// The standalone policy holds for the payment too, but for the group.
	if err := w.Check(pay); err != nil {
		return nil, err
	}
	m, err := abi.MethodFromSignature(c.Method)
	if err != nil {
		return nil, err
	}
	call := types.Transaction{Type: types.ApplicationCallTx, Header: header}
	call.Sender, call.ApplicationID = caller, types.AppIndex(c.App)
	call.ApplicationArgs = [][]byte{
		m.GetSelector(),
		binary.BigEndian.AppendUint64(nil, c.Slot),
		append([]byte{0, 32}, c.Value[:]...), // byte[] starts with its length
	}
	id, err := algo.ComputeGroupID([]types.Transaction{pay, call})
	if err != nil {
		return nil, err
	}
	pay.Group, call.Group = id, id
	policy := *w
	return &Relayed{w: &policy, call: c, group: [2]types.Transaction{pay, call}, relay: relay}, nil
}

// Group returns copies of the payment and the call, for a comparison.
func (r *Relayed) Group() [2]types.Transaction {
	if r == nil || r.w == nil {
		return [2]types.Transaction{}
	}
	group := r.group
	args := make([][]byte, len(group[1].ApplicationArgs))
	for i, arg := range group[1].ApplicationArgs {
		args[i] = bytes.Clone(arg)
	}
	group[1].ApplicationArgs = args
	return group
}

// Summary shows what a signature allows: network, application, amount, fee,
// rounds, the call and the ID of the payment.
func (r *Relayed) Summary() string {
	if r == nil || r.w == nil {
		return ""
	}
	pay, call := r.group[0], r.group[1]
	return fmt.Sprintf("Network %s   genesis %s\nPay %d microAlgos to app %d   %s\nFee %d microAlgos for both transactions\nRounds %d through %d\nThen call %s with slot %d and value %s\nThrough the relay %s\nPayment ID %s\n",
		pay.GenesisID, base64.StdEncoding.EncodeToString(pay.GenesisHash[:]), pay.Amount, r.call.App, pay.Receiver, pay.Fee, pay.FirstValid, pay.LastValid,
		r.call.Method, r.call.Slot, base64.StdEncoding.EncodeToString(r.call.Value[:]), call.Sender, r.PaymentID())
}

// PaymentID returns the ID of the grouped payment to confirm before unlocking keys.
func (r *Relayed) PaymentID() string {
	if r == nil || r.w == nil {
		return ""
	}
	return algo.GetTxID(r.group[0])
}

// Sign authorizes both transactions through the ID of the grouped payment.
func (r *Relayed) Sign(signer crypto.Signer) (Approval, error) {
	if r == nil || r.w == nil {
		return Approval{}, errNoRelayed
	}
	return r.w.signPayment(r.group[0], signer)
}

// Verify authenticates a detached approval for exactly this group.
func (r *Relayed) Verify(a Approval) error {
	if r == nil || r.w == nil {
		return errNoRelayed
	}
	return r.w.verifyPayment(r.group[0], a)
}

// Assemble returns both signed transactions as concatenated MessagePack.
func (r *Relayed) Assemble(approvals ...Approval) ([]byte, error) {
	if r == nil || r.w == nil {
		return nil, errNoRelayed
	}
	pay, err := r.w.assemblePayment(r.group[0], approvals)
	if err != nil {
		return nil, err
	}
	account, err := algo.MakeLogicSigAccountEscrowChecked(r.relay, nil)
	if err != nil {
		return nil, err
	}
	_, call, err := algo.SignLogicSigAccountTransaction(account, r.group[1])
	if err != nil {
		return nil, err
	}
	return append(pay, call...), nil
}
