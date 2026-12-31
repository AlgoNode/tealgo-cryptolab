package main

import (
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AlgoNode/tealgo-cryptolab/cmd/clwallet/internal/portable"
	"github.com/gdamore/tcell/v2"
	"github.com/makiuchi-d/gozxing"
)

func requireOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func key(r rune) *tcell.EventKey          { return tcell.NewEventKey(tcell.KeyRune, r, 0) }
func special(k tcell.Key) *tcell.EventKey { return tcell.NewEventKey(k, 0, 0) }
func typeText(t *testing.T, d *desk, text string) {
	t.Helper()
	for _, r := range text {
		requireOK(t, d.press(key(r)))
	}
}
func simulation(t *testing.T) tcell.SimulationScreen {
	t.Helper()
	screen := tcell.NewSimulationScreen("UTF-8")
	requireOK(t, screen.Init())
	t.Cleanup(screen.Fini)
	screen.SetSize(80, 24)
	return screen
}
func contents(s tcell.Screen) string {
	var b strings.Builder
	w, h := s.Size()
	for y := range h {
		for x := range w {
			r, _, _, _ := s.GetContent(x, y)
			b.WriteRune(r)
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// Exercise the interactive approval path for every policy, and return the
// TUI's assembled bytes for submission by the private-ledger test.
func exerciseDesk(t *testing.T, profile, request string, paths []string, expected []byte) []byte {
	t.Helper()
	p, w, err := loadWallet(profile)
	requireOK(t, err)
	d := desk{root: t.TempDir(), policy: p, wallet: w}
	screen := simulation(t)
	d.draw(screen)
	if !strings.Contains(contents(screen), p.Address) {
		t.Fatal("missing policy address")
	}
	last := ownerCount(p) - 1
	d.cursor = last
	requireOK(t, d.press(key('P')))
	if d.animation.kind != "PUBLIC" {
		t.Fatal("expected public key frames")
	}
	requireOK(t, d.press(special(tcell.KeyEscape)))
	d.cursor = 0
	d.incoming = portable.FrameSet{Kind: "public"}
	name := map[string]string{"pay44": "small.pub", "pay65": "a.pub", "quorum": "c.pub", "hybrid": "ed.pub"}[profile]
	for _, text := range portable.SplitFrames("public", file(t, name)) {
		requireOK(t, d.receive(text))
	}
	if d.cursor != last {
		t.Fatal("wrong owner match")
	}
	requireOK(t, d.press(key('N')))
	for _, v := range []string{p.Address, "101", "123", "456", "test", "", "public note"} {
		typeText(t, &d, v)
		requireOK(t, d.press(special(tcell.KeyEnter)))
	}
	if d.payment.tx.Amount != 101 || string(d.payment.tx.Note) != "public note" || d.payment.tx.Fee != w.MinimumFee() {
		t.Fatal("unexpected interactive payment")
	}
	requireOK(t, d.press(key('X')))
	requireOK(t, d.press(key('o')))
	typeText(t, &d, request)
	requireOK(t, d.press(special(tcell.KeyEnter)))
	s := d.payment
	d.draw(screen)
	if !strings.Contains(contents(screen), s.tx.Receiver.String()) {
		t.Fatal("missing payment review", contents(screen))
	}
	for i := 0; i < 16 && !strings.Contains(contents(screen), s.id); i++ {
		requireOK(t, d.press(special(tcell.KeyPgDn)))
		d.draw(screen)
	}
	if !strings.Contains(contents(screen), s.id) {
		t.Fatal("missing transaction ID")
	}
	if d.press(key('a')) == nil {
		t.Fatal("assembled without approvals")
	}
	for _, path := range paths {
		requireOK(t, d.press(key('i')))
		typeText(t, &d, path)
		requireOK(t, d.press(special(tcell.KeyEnter)))
		if d.importFile(path) == nil {
			t.Fatal("duplicate approval accepted")
		}
	}
	if len(s.approvals) != w.Required() {
		t.Fatal("incorrect progress")
	}
	d.draw(screen)
	if !strings.Contains(contents(screen), "READY") {
		t.Fatal("ready state missing")
	}
	requireOK(t, d.press(key(' ')))
	if d.press(key('a')) == nil {
		t.Fatal("ignored deselected approval")
	}
	requireOK(t, d.press(key(' ')))
	requireOK(t, d.press(key('a')))
	raw := file(t, filepath.Join(s.dir, "signed.txn"))
	if !bytes.Equal(raw, expected) {
		t.Fatal("assembly differs from CLI")
	}
	requireOK(t, d.open(request))
	if !bytes.Equal(d.payment.signed, expected) || len(d.payment.chosen) != w.Required() {
		t.Fatal("resume lost approvals")
	}
	if profile == "quorum" {
		// Submit the assembly that incorporates the camera-delivered signature.
		raw = testSigner(t, d, screen, request, paths)
		requireOK(t, d.press(key('t')))
		receiver := desk{root: t.TempDir(), policy: p, wallet: w}
		requireOK(t, receiver.open(request))
		receiver.incoming = portable.FrameSet{Kind: "signed"}
		for _, frame := range portable.SplitFrames("signed", raw) {
			requireOK(t, receiver.receive(frame))
		}
		if !bytes.Equal(receiver.payment.signed, raw) {
			t.Fatal("lost signed transaction")
		}
		requireOK(t, receiver.open("other.tx"))
		if receiver.payment.acceptSigned(p, w, raw) == nil {
			t.Fatal("accepted another signed payment")
		}
		requireOK(t, os.WriteFile(s.path(0), []byte("{}"), 0600))
		if d.open(request) == nil {
			t.Fatal("resumed with corrupt approval")
		}
	}
	return raw
}

func testSigner(t *testing.T, origin desk, screen tcell.SimulationScreen, request string, paths []string) []byte {
	t.Helper()
	signer := desk{policy: origin.policy, wallet: origin.wallet, root: t.TempDir(), key: "c"}
	requireOK(t, origin.press(key('r')))
	signer.incoming = portable.FrameSet{Kind: "request"}
	for _, frame := range portable.SplitFrames("request", file(t, request)) {
		requireOK(t, signer.receive(frame))
	}
	requireOK(t, signer.press(key('s')))
	typeText(t, &signer, "wrong")
	if signer.press(special(tcell.KeyEnter)) == nil || signer.field != nil {
		t.Fatal("incorrect TxID accepted")
	}
	requireOK(t, signer.press(key('s')))
	typeText(t, &signer, signer.payment.id)
	requireOK(t, signer.press(special(tcell.KeyEnter)))
	typeText(t, &signer, strings.TrimSpace(testInput))
	signer.draw(screen)
	if !strings.Contains(contents(screen), "*****") || strings.Contains(contents(screen), "synthetic") {
		t.Fatal("passphrase masking failed")
	}
	requireOK(t, signer.press(special(tcell.KeyEnter)))
	if signer.cursor != 2 {
		t.Fatal("wrong signer")
	}
	requireOK(t, signer.press(special(tcell.KeyEnter)))
	receive := desk{policy: origin.policy, wallet: origin.wallet, root: t.TempDir()}
	requireOK(t, receive.open(request))
	a := signer.animation
	if !a.tick(a.next) || a.index != 1 {
		t.Fatal("animation failed to advance")
	}
	requireOK(t, signer.press(special(tcell.KeyLeft)))
	if !a.paused || a.index != 0 || a.tick(a.next) {
		t.Fatal("step or pause failed")
	}
	signer.draw(screen)
	if !strings.Contains(contents(screen), "Zoom out") {
		t.Fatal("cropped QR")
	}
	transferVideo(t, &signer, &receive, screen)
	if len(receive.payment.approvals) != 1 || receive.cursor != 2 {
		t.Fatal("camera approval tracking")
	}
	requireOK(t, receive.open(request))
	if len(receive.payment.approvals) != 1 {
		t.Fatal("session lost approval")
	}
	requireOK(t, receive.importFile(paths[1]))
	requireOK(t, receive.press(key('a')))
	signed := file(t, filepath.Join(receive.payment.dir, "signed.txn"))
	requireOK(t, receive.open("other.tx"))
	if len(receive.payment.approvals) != 0 || receive.importFile(paths[1]) == nil {
		t.Fatal("approval crossed transaction boundary")
	}
	return signed
}

// Recover pixels from the terminal cells, including their foreground and
// background colors, rather than passing encoder output straight to the reader.
func renderedQR(t *testing.T, d *desk, screen tcell.SimulationScreen) image.Image {
	t.Helper()
	screen.SetSize(128, 72)
	d.draw(screen)
	im := image.NewGray(image.Rect(0, 0, 640, 720))
	for y := range 72 {
		for x := range 128 {
			ch, _, style, _ := screen.GetContent(x, y)
			if ch != '▀' {
				continue
			}
			fg, bg, _ := style.Decompose()
			for dy, ink := range []tcell.Color{fg, bg} {
				if ink != tcell.ColorWhite {
					continue
				}
				for i := range 5 {
					for j := range 5 {
						im.SetGray(5*x+i, 10*y+5*dy+j, color.Gray{255})
					}
				}
			}
		}
	}
	return im
}
func transferVideo(t *testing.T, from, to *desk, screen tcell.SimulationScreen) {
	t.Helper()
	dir := t.TempDir()
	to.incoming = portable.FrameSet{Kind: "approval"}
	var texts []string
	for i := range from.animation.codes {
		requireOK(t, from.press(special(tcell.KeyLeft)))
		im := renderedQR(t, from, screen)
		text, err := portable.DecodeQR(im)
		requireOK(t, err)
		texts = append(texts, text)
		var buf bytes.Buffer
		requireOK(t, png.Encode(&buf, im))
		requireOK(t, save(filepath.Join(dir, fmt.Sprintf("%02d.png", i)), buf.Bytes()))
	}
	if _, err := exec.LookPath("ffmpeg"); err != nil {
		t.Log("FFmpeg unavailable, checking decoder with rendered frames")
		for _, text := range texts {
			requireOK(t, to.receive(text))
		}
		return
	}
	c, err := captureVideo([]string{"-framerate", "2", "-i", filepath.Join(dir, "%02d.png")})
	requireOK(t, err)
	to.scan = c
	defer to.stopScan()
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	for to.scan != nil {
		select {
		case text := <-c.results:
			requireOK(t, to.receive(text))
		case err := <-c.done:
			t.Fatal("capture stopped before completion", to.incoming.Count, err)
		case <-timer.C:
			t.Fatal("camera timeout")
		}
	}
	t.Logf("camera pipeline received %d terminal QR frames in reverse order", len(texts))
}

func TestCamera(t *testing.T) {
	for _, osName := range []string{"linux", "darwin"} {
		if _, err := deviceInput(osName, -1); err == nil {
			t.Fatal("accepted negative device")
		}
		if _, err := deviceInput(osName, 0); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := exec.LookPath("ffmpeg"); err != nil {
		t.Skip("no FFmpeg")
	}
	c, err := captureVideo([]string{"-f", "lavfi", "-i", "color=size=640x480"})
	requireOK(t, err)
	d := desk{scan: c}
	requireOK(t, d.press(special(tcell.KeyEscape)))
	if d.scan != nil {
		t.Fatal("camera still active")
	}
}

func TestTerminalControls(t *testing.T) {
	screen := simulation(t)
	screen.SetSize(128, 72)
	d := desk{}
	requireOK(t, d.play("approval", bytes.Repeat([]byte{7}, portable.ChunkSize*3)))
	width := d.animation.codes[0].GetWidth()
	t.Logf("full QR frame needs %d columns and %d rows", width, (width+1)/2+4)
	// A bracketed paste must not trigger the quit shortcut.
	for _, ev := range []tcell.Event{tcell.NewEventPaste(true), key('q'), tcell.NewEventPaste(false), special(tcell.KeyRight), key('+'), key('Q')} {
		requireOK(t, screen.PostEvent(ev))
	}
	requireOK(t, d.run(t.Context(), screen))
	if d.animation.index != 1 || !d.animation.paused || d.animation.speed != 1 {
		t.Fatal("playback keys failed")
	}
}

// These synthetic frame patterns confused the single-candidate detector when
// the white quiet zone was surrounded by a dark terminal.
func TestDenseTerminalQR(t *testing.T) {
	screen := simulation(t)
	for _, seed := range []int{1, 5, 26, 37, 42, 49, 50, 63, 75, 105} {
		data := make([]byte, 4514)
		r := rand.New(rand.NewPCG(uint64(seed), 33))
		for i := range data {
			data[i] = byte(r.Uint32())
		}
		frame := portable.SplitFrames("approval", data)[seed%9]
		code, err := portable.EncodeQR(frame, 0)
		requireOK(t, err)
		d := &desk{animation: &animation{codes: []*gozxing.BitMatrix{code}}}
		got, err := portable.DecodeQR(renderedQR(t, d, screen))
		if err != nil || got != frame {
			t.Fatalf("dense frame %d: %v", seed, err)
		}
	}
}
