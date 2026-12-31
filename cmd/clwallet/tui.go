package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/AlgoNode/tealgo-cryptolab/cmd/clwallet/internal/portable"
	"github.com/AlgoNode/tealgo-cryptolab/wallet"
	"github.com/gdamore/tcell/v2"
	"github.com/makiuchi-d/gozxing"
	"github.com/rivo/tview"
)

type desk struct {
	policy         policy
	wallet         *wallet.Wallet
	root, key      string
	camera         int
	payment        *paymentSession
	draft          paymentInput
	cursor, scroll int
	message        string
	failed         bool

	prompt    string
	field     *tview.InputField
	scan      *capture
	incoming  portable.FrameSet
	animation *animation
}

func (c cli) tui(args []string) error {
	var d desk
	var profile, request string
	f := flag.NewFlagSet("clwallet tui", flag.ContinueOnError)
	f.SetOutput(c.errOut)
	f.StringVar(&profile, "wallet", "", "trusted local wallet policy")
	f.StringVar(&request, "request", "", "unsigned payment to open (optional)")
	f.StringVar(&d.key, "key", "", "local encrypted key for signing (optional)")
	f.StringVar(&d.root, "dir", "clwallet-sessions", "private payment session directory")
	f.IntVar(&d.camera, "camera", 0, "local camera number for FFmpeg (0 to 255)")
	f.Usage = func() {
		fmt.Fprintln(c.errOut, "Usage: clwallet tui -wallet WALLET [options] [APPROVAL...]")
		f.PrintDefaults()
	}
	if err := f.Parse(args); err != nil {
		return err
	}
	if d.root == "" || d.camera < 0 || d.camera > 255 {
		return errors.New("set a session directory and camera number in 0 to 255")
	}
	if !c.terminal() {
		return errors.New("tui needs an interactive terminal")
	}
	var err error
	d.policy, d.wallet, err = loadWallet(profile)
	if err != nil {
		return err
	}
	if request != "" {
		if err = d.open(request); err != nil {
			return err
		}
	} else if f.NArg() != 0 {
		return errors.New("provide -request with approval files")
	}
	for _, path := range f.Args() {
		if err = d.importFile(path); err != nil {
			return err
		}
	}
	screen, err := tcell.NewScreen()
	if err != nil {
		return err
	}
	if err = screen.Init(); err != nil {
		return err
	}
	defer screen.Fini()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	return d.run(ctx, screen)
}

func (d *desk) open(path string) error {
	raw, err := read(path, 4096)
	if err != nil {
		return err
	}
	return d.resume(raw)
}
func (d *desk) resume(raw []byte) error {
	s, err := resumePayment(d.root, d.policy, d.wallet, raw)
	if err != nil {
		return err
	}
	d.payment = s
	d.cursor, d.scroll = 0, 0
	d.message = "Review the payment before signing"
	return nil
}
func (d *desk) importFile(path string) error {
	a, err := loadApproval(path)
	if err != nil {
		return err
	}
	return d.admit(a)
}
func (d *desk) admit(a wallet.Approval) error {
	if err := d.payment.admit(d.wallet, a); err != nil {
		return err
	}
	d.cursor = a.Index
	d.message = fmt.Sprintf("Verified and saved approval from owner %d", a.Index)
	return nil
}

func (d *desk) run(ctx context.Context, s tcell.Screen) error {
	events := make(chan tcell.Event)
	quit := make(chan struct{})
	go s.ChannelEvents(events, quit)
	defer close(quit)
	defer d.stopScan()
	s.EnablePaste()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	paste := false
	d.draw(s)
	for {
		var results <-chan string
		var done <-chan error
		if d.scan != nil {
			results = d.scan.results
			done = d.scan.done
		}
		var err error
		select {
		case <-ctx.Done():
			return nil
		case now := <-ticker.C:
			if d.animation == nil || !d.animation.tick(now) {
				continue
			}
		case event, ok := <-events:
			if !ok {
				return nil
			}
			switch ev := event.(type) {
			case *tcell.EventResize:
				s.Sync()
			case *tcell.EventPaste:
				paste = ev.Start()
			case *tcell.EventKey:
				// Pasted text must never trigger actions or submit prompts.
				if paste && (d.field == nil || ev.Key() != tcell.KeyRune) {
					continue
				}
				if ev.Key() == tcell.KeyCtrlC || (unicode.ToLower(ev.Rune()) == 'q' && d.field == nil) {
					return nil
				}
				if w, h := s.Size(); d.animation == nil && ev.Key() != tcell.KeyEscape && (w < minColumns || h < minRows) {
					continue
				}
				d.failed = false
				d.message = ""
				err = d.press(ev)
			}
		case text := <-results:
			err = d.receive(text)
		case err = <-done:
			d.stopScan()
		}
		if err != nil {
			d.message = err.Error()
			d.failed = true
		}
		d.draw(s)
	}
}

func (d *desk) stopScan() {
	if d.scan != nil {
		d.scan.stop()
		d.scan = nil
	}
	d.incoming = portable.FrameSet{}
}
func (d *desk) startScan(kind string) error {
	c, err := openCamera(d.camera)
	if err != nil {
		return err
	}
	d.scan = c
	d.incoming = portable.FrameSet{Kind: kind}
	return nil
}

func (d *desk) receive(text string) error {
	if err := d.incoming.Add(text); err != nil {
		return err
	}
	d.failed = false
	d.message = ""
	if d.incoming.Count != len(d.incoming.Parts) {
		return nil
	}
	kind := d.incoming.Kind
	raw, err := d.incoming.Payload()
	d.stopScan()
	if err != nil {
		return err
	}
	switch kind {
	case "public":
		for i := range ownerCount(d.policy) {
			key, err := d.policy.ownerPEM(i)
			if err != nil {
				return err
			}
			if bytes.Equal(raw, key) {
				d.cursor = i
				d.message = fmt.Sprintf("Public key matches owner %d", i)
				return nil
			}
		}
		return errors.New("public key does not match any registered owner")
	case "request":
		return d.resume(raw)
	case "approval":
		var a wallet.Approval
		if err = portable.ParseJSON(raw, &a); err != nil {
			return err
		}
		return d.admit(a)
	case "signed":
		if err = d.payment.acceptSigned(d.policy, d.wallet, raw); err != nil {
			return err
		}
		d.message = "Verified and saved signed.txn"
		return nil
	}
	return errors.New("unexpected transfer")
}

const (
	openPrompt     = "Request file"
	approvalPrompt = "Approval file"
	keyPrompt      = "Encrypted key file"
	confirmPrompt  = "Full reviewed TxID"
	passPrompt     = "Passphrase"
	toPrompt       = "Recipient"
	amountPrompt   = "Amount in microAlgos"
	firstPrompt    = "First valid round"
	lastPrompt     = "Last valid round"
	genPrompt      = "Genesis ID (optional)"
	feePrompt      = "Fee (empty for minimum)"
	notePrompt     = "Public note (optional)"
)

func (d *desk) ask(label string) {
	d.prompt = label
	d.field = tview.NewInputField().SetLabel(label + "  ").SetFieldBackgroundColor(tcell.ColorDarkSlateGray).SetAcceptanceFunc(func(text string, _ rune) bool { return len(text) <= 4096 })
	if label == passPrompt {
		d.field.SetMaskCharacter('*')
	}
	d.field.Focus(nil)
}
func (d *desk) submit() error {
	value := d.field.GetText()
	d.field = nil
	if value == "" && d.prompt != genPrompt && d.prompt != feePrompt && d.prompt != notePrompt {
		return errors.New("empty input")
	}
	switch d.prompt {
	case toPrompt:
		d.draft = paymentInput{to: value}
		d.ask(amountPrompt)
	case amountPrompt, firstPrompt, lastPrompt, feePrompt:
		if value == "" {
			value = "0"
		}
		n, err := strconv.ParseUint(value, 10, 64)
		if err != nil {
			return errors.New("expected a whole decimal number")
		}
		switch d.prompt {
		case amountPrompt:
			d.draft.amount = n
			d.ask(firstPrompt)
		case firstPrompt:
			d.draft.first = n
			d.ask(lastPrompt)
		case lastPrompt:
			d.draft.last = n
			d.ask(genPrompt)
		case feePrompt:
			d.draft.fee = n
			d.ask(notePrompt)
		}
	case genPrompt:
		d.draft.genID = value
		d.ask(feePrompt)
	case notePrompt:
		d.draft.note = value
		tx, err := d.draft.build(d.policy, d.wallet)
		if err != nil {
			return err
		}
		raw, err := d.wallet.Encode(tx)
		if err != nil {
			return err
		}
		return d.resume(raw)
	case openPrompt:
		return d.open(value)
	case approvalPrompt:
		return d.importFile(value)
	case keyPrompt:
		d.key = value
		d.ask(confirmPrompt)
	case confirmPrompt:
		if value != d.payment.id {
			return errors.New("transaction ID differs from the displayed payment")
		}
		d.ask(passPrompt)
	case passPrompt:
		encrypted, err := read(d.key, 4096)
		if err != nil {
			return err
		}
		sk, err := portable.DecryptKey(encrypted, value)
		if err != nil {
			return err
		}
		a, err := d.wallet.Sign(d.payment.tx, sk)
		if err != nil {
			return err
		}
		return d.admit(a)
	}
	return nil
}

func (d *desk) press(ev *tcell.EventKey) error {
	if ev.Key() == tcell.KeyEscape {
		d.field = nil
		d.animation = nil
		d.stopScan()
		return nil
	}
	if d.field != nil {
		if ev.Key() == tcell.KeyEnter {
			return d.submit()
		}
		switch ev.Key() {
		case tcell.KeyRune, tcell.KeyLeft, tcell.KeyRight, tcell.KeyHome, tcell.KeyEnd, tcell.KeyBackspace, tcell.KeyBackspace2, tcell.KeyDelete:
			d.field.InputHandler()(ev, nil)
		}
		return nil
	}
	if d.scan != nil {
		return nil
	}
	if d.animation != nil {
		d.animation.control(ev)
		return nil
	}
	s := d.payment
	switch unicode.ToLower(ev.Rune()) {
	case 'n':
		d.ask(toPrompt)
		return nil
	case 'u':
		return d.startScan("public")
	case 'p':
		raw, err := d.policy.ownerPEM(d.cursor)
		if err != nil {
			return err
		}
		return d.play("public", raw)
	case 'o':
		d.ask(openPrompt)
		return nil
	case 'c':
		if s == nil {
			return d.startScan("request")
		}
		return d.startScan("approval")
	case 'x':
		d.payment = nil
		d.cursor, d.scroll = 0, 0
		return nil
	}
	if s == nil {
		return nil
	}
	switch ev.Key() {
	case tcell.KeyUp:
		d.cursor = max(0, d.cursor-1)
	case tcell.KeyDown:
		d.cursor = min(ownerCount(d.policy)-1, d.cursor+1)
	case tcell.KeyPgDn:
		d.scroll += 5
	case tcell.KeyPgUp:
		d.scroll = max(0, d.scroll-5)
	case tcell.KeyEnter:
		a, ok := s.approvals[d.cursor]
		if !ok {
			return errors.New("this owner has no approval yet")
		}
		data, err := json.MarshalIndent(a, "", "  ")
		if err != nil {
			return err
		}
		return d.play("approval", append(data, '\n'))
	}
	switch unicode.ToLower(ev.Rune()) {
	case 'r':
		raw, err := d.wallet.Encode(s.tx)
		if err != nil {
			return err
		}
		return d.play("request", raw)
	case 'v':
		return d.startScan("signed")
	case 't':
		if s.signed == nil {
			return errors.New("assemble the payment first")
		}
		return d.play("signed", s.signed)
	case 'i':
		d.ask(approvalPrompt)
	case 's':
		if d.key == "" {
			d.ask(keyPrompt)
		} else {
			d.ask(confirmPrompt)
		}
	case 'k':
		d.ask(keyPrompt)
	case ' ':
		if s.signed != nil {
			return errors.New("this session already has a signed transaction")
		}
		if _, ok := s.approvals[d.cursor]; !ok {
			return errors.New("choose a verified owner")
		}
		if s.chosen[d.cursor] {
			delete(s.chosen, d.cursor)
		} else if len(s.chosen) < d.wallet.Required() {
			s.chosen[d.cursor] = true
		} else {
			return errors.New("deselect one owner first")
		}
	case 'a':
		if err := s.assemble(d.wallet); err != nil {
			return err
		}
		d.message = "Saved signed.txn   •   T shows signed QR"
	}
	return nil
}

type animation struct {
	kind         string
	codes        []*gozxing.BitMatrix
	index, speed int
	next         time.Time
	paused       bool
}

var intervals = []time.Duration{250 * time.Millisecond, 500 * time.Millisecond, 800 * time.Millisecond, 1200 * time.Millisecond, 2 * time.Second}

func (d *desk) play(kind string, data []byte) error {
	if len(data) == 0 || len(data) > portable.ChunkSize*portable.MaxFrames {
		return errors.New("invalid QR payload size")
	}
	a := &animation{kind: strings.ToUpper(kind), speed: 2}
	for _, frame := range portable.SplitFrames(kind, data) {
		code, err := portable.EncodeQR(frame, 0)
		if err != nil {
			return err
		}
		a.codes = append(a.codes, code)
	}
	a.next = time.Now().Add(intervals[a.speed])
	d.animation = a
	return nil
}
func (a *animation) tick(now time.Time) bool {
	if a.paused || len(a.codes) == 1 || now.Before(a.next) {
		return false
	}
	a.index = (a.index + 1) % len(a.codes)
	a.next = now.Add(intervals[a.speed])
	return true
}
func (a *animation) control(ev *tcell.EventKey) {
	switch ev.Key() {
	case tcell.KeyLeft:
		a.index = (a.index + len(a.codes) - 1) % len(a.codes)
		a.paused = true
	case tcell.KeyRight:
		a.index = (a.index + 1) % len(a.codes)
		a.paused = true
	}
	switch ev.Rune() {
	case ' ':
		a.paused = !a.paused
	case '+', '=':
		a.speed = max(0, a.speed-1)
	case '-':
		a.speed = min(len(intervals)-1, a.speed+1)
	}
	a.next = time.Now().Add(intervals[a.speed])
}
