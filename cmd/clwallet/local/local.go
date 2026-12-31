// Package local has the steps of clwallet that touch files, passphrases and
// approvals, for other offline commands that use its keys and policies.
package local

import (
	"bufio"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/AlgoNode/tealgo-cryptolab/cmd/clwallet/internal/portable"
	"github.com/AlgoNode/tealgo-cryptolab/wallet"
	"golang.org/x/term"
)

// CLI has the streams of a command.
type CLI struct {
	In          io.Reader
	Out, ErrOut io.Writer
}

// Payment is what Approve handles: a standalone payment, or one with a call.
type Payment struct {
	ID       string
	Required int
	Sign     func(crypto.Signer) (wallet.Approval, error)
	Verify   func(wallet.Approval) error
	Assemble func(...wallet.Approval) ([]byte, error)
}

// Options are the flags of the commands sign, verify and assemble.
type Options struct {
	Key, Confirm, In, Out string
	Pipe                  bool // passphrase from standard input
	Approvals             []string
}

// Approve runs inspect, sign, verify or assemble for a payment that the caller
// has checked and shown.
func (c CLI) Approve(cmd string, p Payment, o Options) error {
	switch cmd {
	case "inspect":
		return nil
	case "sign":
		if o.Confirm == "" {
			if o.Pipe || !c.Terminal() {
				return errors.New("supply the reviewed transaction ID with -confirm")
			}
			fmt.Fprint(c.ErrOut, "Enter the full transaction ID to approve: ")
			line, err := ReadLine(c.In)
			if err != nil {
				return err
			}
			o.Confirm = line
		}
		if o.Confirm != p.ID {
			return errors.New("transaction ID does not match the reviewed payment")
		}
		sk, err := c.Unlock(o.Key, o.Pipe)
		if err != nil {
			return err
		}
		a, err := p.Sign(sk)
		if err != nil {
			return err
		}
		if err = SaveJSON(o.Out, a); err != nil {
			return err
		}
		fmt.Fprintf(c.Out, "Signed by owner %d\n", a.Index)
	case "verify":
		a, err := LoadApproval(o.In)
		if err != nil {
			return err
		}
		if err = p.Verify(a); err != nil {
			return err
		}
		fmt.Fprintf(c.Out, "Valid approval from owner %d for %s\n", a.Index, p.ID)
	case "assemble":
		if len(o.Approvals) != p.Required {
			return fmt.Errorf("need exactly %d approval files", p.Required)
		}
		var approvals []wallet.Approval
		for _, name := range o.Approvals {
			a, err := LoadApproval(name)
			if err != nil {
				return err
			}
			approvals = append(approvals, a)
		}
		raw, err := p.Assemble(approvals...)
		if err != nil {
			return err
		}
		if err = Save(o.Out, raw); err != nil {
			return err
		}
		fmt.Fprintf(c.Out, "Assembled %s (%d bytes). No broadcast.\n", p.ID, len(raw))
	}
	return nil
}

func (c CLI) Terminal() bool {
	file, ok := c.In.(*os.File)
	return ok && term.IsTerminal(int(file.Fd()))
}

// ReadLine reads one line of up to 4096 bytes.
func ReadLine(in io.Reader) (string, error) {
	line, err := bufio.NewReaderSize(io.LimitReader(in, 4099), 4098).ReadString('\n')
	if err != nil && err != io.EOF {
		return "", err
	}
	line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
	if len(line) > 4096 || len(line) == 0 {
		return "", errors.New("expected a nonempty line of up to 4096 bytes")
	}
	return line, nil
}

// Read reads a regular file of a limited size.
func Read(name string, limit int64) ([]byte, error) {
	if name == "" {
		return nil, errors.New("missing input file")
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("expected a size-limited regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(b)) > limit {
		return nil, errors.New("input file too large")
	}
	return b, err
}

// Save writes a new file. Exclusive creation protects existing keys, policies and signed artifacts.
func Save(name string, data []byte) error {
	f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		os.Remove(name)
	}
	return err
}

// SaveJSON writes a new file of indented JSON.
func SaveJSON(name string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return Save(name, append(data, '\n'))
}

// LoadApproval reads the approval of one key.
func LoadApproval(name string) (wallet.Approval, error) {
	var a wallet.Approval
	b, err := Read(name, 8192)
	if err != nil {
		return a, err
	}
	err = portable.ParseJSON(b, &a)
	return a, err
}

// Password asks for a passphrase, twice for a new key, or reads it from a pipe.
func (c CLI) Password(pipe, create bool) (string, error) {
	if pipe {
		if c.Terminal() {
			return "", errors.New("use a pipe for -passphrase-stdin")
		}
		return ReadLine(c.In)
	}
	if !c.Terminal() {
		return "", errors.New("unlocking needs a terminal or -passphrase-stdin")
	}
	prompt := func(label string) (string, error) {
		fmt.Fprint(c.ErrOut, label)
		b, err := term.ReadPassword(int(c.In.(*os.File).Fd()))
		defer clear(b)
		fmt.Fprintln(c.ErrOut)
		if err != nil {
			return "", err
		}
		if len(b) == 0 || len(b) > 4096 {
			return "", errors.New("passphrase must be 1 to 4096 bytes")
		}
		return string(b), nil
	}
	pass, err := prompt("Passphrase: ")
	if err != nil {
		return "", err
	}
	if create {
		again, err := prompt("Repeat passphrase: ")
		if err != nil {
			return "", err
		}
		if pass != again {
			return "", errors.New("passphrases differ")
		}
	}
	return pass, nil
}

// Unlock decrypts a signing key.
func (c CLI) Unlock(name string, pipe bool) (crypto.Signer, error) {
	encrypted, err := Read(name, 4096)
	if err != nil {
		return nil, err
	}
	pass, err := c.Password(pipe, false)
	if err != nil {
		return nil, err
	}
	return portable.DecryptKey(encrypted, pass)
}

// LoadWallet reads a policy and compiles its wallet.
func LoadWallet(name string) (portable.Policy, *wallet.Wallet, error) {
	data, err := Read(name, 512<<10)
	if err != nil {
		return portable.Policy{}, nil, err
	}
	return portable.ParsePolicy(data)
}
