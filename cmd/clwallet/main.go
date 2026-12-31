// Command clwallet manages encrypted keys and offline CryptoLab payments.
package main

import (
	"crypto"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/AlgoNode/tealgo-cryptolab/cmd/clwallet/local"
	"github.com/AlgoNode/tealgo-cryptolab/wallet"
	algo "github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

const usage = `clwallet  Offline CryptoLab payments for AVM 14

  tui        -wallet WALLET [-request REQUEST] [-key KEY] [-dir DIRECTORY] [-camera N] [APPROVAL...]
  keygen     -kind mldsa44|mldsa65|ed25519 -out KEY    also writes KEY.pub
  public     -key KEY -out PUBLIC
  policy     -mode pay44|pay65|hybrid|quorum -genesis BASE64 [-m M] -out WALLET PUBLIC...
  address    -wallet WALLET [-details]
  request    -wallet WALLET -to ADDRESS -amount MICROALGOS -first ROUND -last ROUND -out REQUEST
  inspect    -wallet WALLET -request REQUEST
  sign       -wallet WALLET -request REQUEST -key KEY -out APPROVAL [-confirm TXID]
  verify     -wallet WALLET -request REQUEST -in APPROVAL
  assemble   -wallet WALLET -request REQUEST -out SIGNED APPROVAL...
  qr-export  -type public|request|approval|signed -in FILE -out DIRECTORY
  qr-import  -type public|request|approval|signed -out FILE (-camera N | FRAME...)

CL15 pledges have a command of their own, clpledge, with the same keys and policies.
QR commands need -wallet except for public keys. Approvals also need -request.
For signed QR transfers, use -request to pin the expected payment.
Use COMMAND -h for flags. No command submits a transaction.`

var errPledge = errors.New("CL15 pledges are signed with clpledge, which takes the same flags, keys and policies. It is not published yet")

// The steps that clpledge uses too.
var (
	read         = local.Read
	save         = local.Save
	saveJSON     = local.SaveJSON
	loadApproval = local.LoadApproval
)

type cli struct {
	in          io.Reader
	out, errOut io.Writer
}

func (c cli) local() local.CLI { return local.CLI{In: c.in, Out: c.out, ErrOut: c.errOut} }

func (c cli) terminal() bool { return c.local().Terminal() }

func main() {
	c := cli{os.Stdin, os.Stdout, os.Stderr}
	if err := c.run(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "clwallet:", err)
		os.Exit(1)
	}
}

func (c cli) run(args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintln(c.out, usage)
		return nil
	}
	cmd := args[0]
	if cmd == "tui" {
		return c.tui(args[1:])
	}
	f := flag.NewFlagSet("clwallet "+cmd, flag.ContinueOnError)
	f.SetOutput(c.errOut)
	var out, in, profile, req, key, kind, mode, genesis, confirm string
	var payment paymentInput
	var details bool
	if cmd == "address" {
		f.BoolVar(&details, "details", false, "include the authorization and program size, as a relayed payment needs them")
	}
	if cmd == "sign" || cmd == "verify" || cmd == "inspect" || cmd == "assemble" {
		for _, name := range []string{"terms", "digest", "round"} {
			f.Func(name, "moved to the command clpledge", func(string) error { return errPledge })
		}
	}
	var threshold int
	camera := -1
	var pipe bool
	qr := cmd == "qr-export" || cmd == "qr-import"
	if cmd != "address" && cmd != "inspect" && cmd != "verify" {
		f.StringVar(&out, "out", "", "new output file or QR directory")
	}
	if cmd != "keygen" && cmd != "public" && cmd != "policy" {
		f.StringVar(&profile, "wallet", "", "trusted local wallet policy")
	}
	if cmd == "sign" || cmd == "verify" || cmd == "inspect" || cmd == "assemble" || qr {
		f.StringVar(&req, "request", "", "unsigned payment file (QR requires it for approvals and allows it for signed payments)")
	}
	if cmd == "verify" || cmd == "qr-export" {
		f.StringVar(&in, "in", "", "input file")
	}
	if cmd == "sign" || cmd == "public" {
		f.StringVar(&key, "key", "", "encrypted signing key")
	}
	if cmd == "sign" || cmd == "public" || cmd == "keygen" {
		f.BoolVar(&pipe, "passphrase-stdin", false, "read one passphrase line from a pipe instead of prompting")
	}
	switch cmd {
	case "keygen":
		f.StringVar(&kind, "kind", "mldsa65", "mldsa44, mldsa65 or ed25519")
	case "policy":
		f.StringVar(&mode, "mode", "", "pay44, pay65, hybrid or quorum")
		f.IntVar(&threshold, "m", 0, "number of approvals for quorum")
		f.StringVar(&genesis, "genesis", "", "trusted network genesis hash in base64")
	case "request":
		f.StringVar(&payment.genID, "genesis-id", "", "network genesis ID")
		f.StringVar(&payment.to, "to", "", "recipient address")
		f.Uint64Var(&payment.amount, "amount", 0, "payment in microAlgos")
		f.Uint64Var(&payment.first, "first", 0, "first valid round")
		f.Uint64Var(&payment.last, "last", 0, "last valid round")
		f.Uint64Var(&payment.fee, "fee", 0, "flat fee in microAlgos (default SDK minimum)")
		f.StringVar(&payment.note, "note", "", "public text note")
	case "sign":
		f.StringVar(&confirm, "confirm", "", "full transaction ID reviewed with inspect")
	case "qr-export", "qr-import":
		f.StringVar(&kind, "type", "", "public, request, approval or signed")
		if cmd == "qr-import" {
			f.IntVar(&camera, "camera", -1, "scan with numbered local camera (0 to 255) instead of files")
		}
	case "address", "public", "inspect", "verify", "assemble":
	default:
		return errors.New("unknown command, run clwallet -h")
	}
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if f.NArg() != 0 && cmd != "policy" && cmd != "assemble" && cmd != "qr-import" {
		return errors.New("unexpected positional argument")
	}
	if f.Lookup("out") != nil && out == "" {
		return errors.New("missing -out")
	}
	switch cmd {
	case "keygen":
		return c.generate(kind, out, pipe)
	case "public":
		sk, err := c.local().Unlock(key, pipe)
		if err != nil {
			return err
		}
		return savePublic(out, sk)
	case "policy":
		p, err := makePolicy(mode, genesis, threshold, f.Args())
		if err != nil {
			return err
		}
		if err = saveJSON(out, p); err != nil {
			return err
		}
		fmt.Fprintln(c.out, p.Address)
		return nil
	}
	if qr {
		return c.exchange(cmd, kind, profile, req, in, out, camera, f.Args())
	}
	p, w, err := loadWallet(profile)
	if err != nil {
		return err
	}
	if cmd == "address" {
		fmt.Fprintln(c.out, w.Address())
		if details {
			fmt.Fprintf(c.out, "authorization %s\nprogram_bytes %d\n", p.Config.Mode, len(w.Program()))
		}
		return nil
	}
	if cmd == "request" {
		tx, err := payment.build(p, w)
		if err != nil {
			return err
		}
		raw, err := w.Encode(tx)
		if err != nil {
			return err
		}
		if err = save(out, raw); err != nil {
			return err
		}
		c.show(tx)
		return nil
	}
	tx, err := loadRequest(w, req)
	if err != nil {
		return err
	}
	if cmd == "inspect" || cmd == "sign" {
		c.show(tx)
	}
	return c.local().Approve(cmd, local.Payment{
		ID: algo.GetTxID(tx), Required: w.Required(),
		Sign:     func(key crypto.Signer) (wallet.Approval, error) { return w.Sign(tx, key) },
		Verify:   func(a wallet.Approval) error { return w.Verify(tx, a) },
		Assemble: func(a ...wallet.Approval) ([]byte, error) { return w.Assemble(tx, a...) },
	}, local.Options{Key: key, Pipe: pipe, Confirm: confirm, In: in, Out: out, Approvals: f.Args()})
}

type paymentInput struct {
	to, genID, note          string
	amount, first, last, fee uint64
}

func (in paymentInput) build(p policy, w *wallet.Wallet) (types.Transaction, error) {
	if in.first == 0 || in.last == 0 || in.amount == 0 {
		return types.Transaction{}, errors.New("set positive amount and validity rounds")
	}
	dest, err := types.DecodeAddress(in.to)
	if err != nil {
		return types.Transaction{}, errors.New("invalid recipient address")
	}
	sp := types.SuggestedParams{
		GenesisHash: p.Config.GenesisHash[:], GenesisID: in.genID,
		FirstRoundValid: types.Round(in.first), LastRoundValid: types.Round(in.last),
		FlatFee: in.fee != 0, Fee: types.MicroAlgos(in.fee),
	}
	return w.Payment(dest, in.amount, []byte(in.note), sp)
}

func (c cli) show(tx types.Transaction) {
	fmt.Fprintf(c.out, "Sender       %s\nRecipient    %s\nAmount       %d microAlgos\nFee          %d microAlgos\nRounds       %d through %d\nGenesis ID   %+q\nGenesis hash %s\nNote         %+q\nLease        %x\nTxID         %s\n",
		tx.Sender, tx.Receiver, tx.Amount, tx.Fee, tx.FirstValid, tx.LastValid, tx.GenesisID, base64.StdEncoding.EncodeToString(tx.GenesisHash[:]), tx.Note, tx.Lease, algo.GetTxID(tx))
}

func loadRequest(w *wallet.Wallet, name string) (types.Transaction, error) {
	b, err := read(name, 4096)
	if err != nil {
		return types.Transaction{}, err
	}
	return w.Decode(b)
}
