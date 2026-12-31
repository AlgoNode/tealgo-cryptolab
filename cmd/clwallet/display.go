package main

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	"github.com/AlgoNode/tealgo-cryptolab/wallet"
	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

const minColumns, minRows = 80, 24

var (
	accent = tcell.NewHexColor(0x61e6d5)
	muted  = tcell.NewHexColor(0xa6b8cf)
	ink    = tcell.NewHexColor(0xf1f6fc)
	warn   = tcell.NewHexColor(0xffbf69)
	panel  = tcell.NewHexColor(0x101a2b)
)

type canvas struct {
	tcell.Screen
	width, height int
}

func (c canvas) line(row int, color tcell.Color, text string) {
	tview.Print(c.Screen, tview.Escape(text), 2, row, c.width-4, tview.AlignLeft, color)
}
func (c canvas) center(row int, color tcell.Color, text string) {
	tview.Print(c.Screen, tview.Escape(text), 0, row, c.width, tview.AlignCenter, color)
}
func (d *desk) draw(s tcell.Screen) {
	w, h := s.Size()
	c := canvas{s, w, h}
	s.HideCursor()
	s.Fill(' ', tcell.StyleDefault.Background(panel))
	defer s.Show()
	if d.animation != nil {
		d.animation.draw(c)
		return
	}
	if w < minColumns || h < minRows {
		c.center(h/2, warn, "Enlarge terminal to 80 × 24")
		return
	}
	c.line(0, accent, fmt.Sprintf("CRYPTOLAB   /   OFFLINE WALLET      %s    ·    AVM 14", strings.ToUpper(string(d.policy.Config.Mode))))
	if d.scan != nil {
		d.drawCamera(c)
	} else if d.payment == nil {
		c.line(3, muted, "ESCROW ADDRESS")
		c.line(4, ink, d.policy.Address)
		c.line(6, muted, "GENESIS HASH")
		c.line(7, ink, base64.StdEncoding.EncodeToString(d.policy.Config.GenesisHash[:]))
		c.line(10, accent, fmt.Sprintf("%d of %d signatures required", d.wallet.Required(), ownerCount(d.policy)))
		c.line(12, ink, "O   Open a payment request from disk")
		c.line(14, ink, "C   Scan a request with the camera")
		c.line(16, ink, "N   Prepare a new payment")
		c.line(18, ink, fmt.Sprintf("U   Identify a public key     P   Show public key %d", d.cursor))
		c.line(h-2, muted, "Q   Quit     •     A camera runs only while scanning")
	} else {
		d.drawPayment(c)
	}
	if d.field != nil {
		d.field.SetRect(2, h-5, w-4, 1)
		d.field.Draw(s)
		c.line(h-4, warn, "Enter confirms   ·   Esc cancels")
	} else if d.message != "" {
		color := accent
		if d.failed {
			color = warn
		}
		c.line(h-5, color, d.message)
	}
}

func (d *desk) drawCamera(c canvas) {
	set := &d.incoming
	y := c.height/2 - 5
	c.center(y, accent, fmt.Sprintf("CAMERA %d   /   SCANNING %s", d.camera, strings.ToUpper(set.Kind)))
	c.center(y+2, ink, "Center the whole QR code in view. Keep the white border visible.")
	if len(set.Parts) > 0 {
		var bar strings.Builder
		for _, p := range set.Parts {
			if p == nil {
				bar.WriteRune('·')
			} else {
				bar.WriteRune('█')
			}
		}
		c.center(y+4, accent, bar.String())
		c.center(y+6, ink, fmt.Sprintf("%d of %d frames received", set.Count, len(set.Parts)))
	} else {
		c.center(y+4, muted, "Waiting for a CLW1 frame…")
	}
	c.center(c.height-2, muted, "Esc  Stop camera     ·     Q  Quit")
}

func (d *desk) drawPayment(c canvas) {
	s := d.payment
	h := c.height
	var b strings.Builder
	cli{out: &b}.show(s.tx)
	// show quotes non-ASCII and control bytes. Wrap the resulting ASCII
	// before drawing to make every byte of long notes and leases reviewable.
	var lines []string
	for _, line := range strings.Split(strings.TrimSpace(b.String()), "\n") {
		for len(line) > c.width-4 {
			lines = append(lines, line[:c.width-4])
			line = line[c.width-4:]
		}
		lines = append(lines, line)
	}
	ownerRows := min(ownerCount(d.policy), max(3, (h-12)/3))
	heading := h - 6 - ownerRows
	room := heading - 2
	d.scroll = min(d.scroll, max(0, len(lines)-room))
	c.line(1, muted, fmt.Sprintf("PAYMENT   %d–%d of %d lines     PgUp / PgDn to review", d.scroll+1, min(len(lines), d.scroll+room), len(lines)))
	for i, line := range lines[d.scroll:min(len(lines), d.scroll+room)] {
		c.line(2+i, ink, line)
	}
	status := "COLLECTING"
	if len(s.chosen) == d.wallet.Required() {
		status = "READY"
	}
	if s.signed != nil {
		status = "SIGNED"
	}
	c.line(heading, accent, fmt.Sprintf("APPROVALS   %d verified   ·   %d/%d selected   ·   %s", len(s.approvals), len(s.chosen), d.wallet.Required(), status))
	start := min(max(0, d.cursor-ownerRows/2), ownerCount(d.policy)-ownerRows)
	for i := start; i < start+ownerRows; i++ {
		label, key := "Ed25519", []byte(d.policy.Config.Ed25519)
		if i < len(d.policy.Config.Owners) {
			label, key = "ML-DSA-65", d.policy.Config.Owners[i]
			if d.policy.Config.Mode == wallet.Pay44 {
				label = "ML-DSA-44"
			}
		}
		digest := sha256.Sum256(key)
		marker, state, color := " ", "pending", muted
		if _, ok := s.approvals[i]; ok {
			state, color = "verified", ink
		}
		if s.chosen[i] {
			state, color = "✓ selected", accent
		}
		if d.cursor == i {
			marker = "›"
			color = warn
		}
		c.line(heading+1+i-start, color, fmt.Sprintf("%s  %03d   %-10s   %x   %s", marker, i, label, digest[:8], state))
	}
	if d.field != nil {
		return
	}
	c.line(h-4, muted, "↑↓ Owner   Space Select   Enter Approval QR   I Import   C Scan approval")
	c.line(h-3, muted, "R Request QR   S Sign   K Change key   A Assemble   T Signed QR")
	c.line(h-2, muted, "V Scan signed   P Public QR   U Scan key   O Open   N New   X Close   Q Quit")
}

// A terminal cell represents two vertical modules. The QR writer includes
// the four-module quiet zone. Never crop or resample a code to make it fit.
func (a *animation) draw(c canvas) {
	code := a.codes[a.index]
	width := a.codes[0].GetWidth()
	rows := (width + 1) / 2
	if c.width < width || c.height < rows+4 {
		c.center(c.height/2, warn, fmt.Sprintf("QR needs %d × %d cells. Zoom out or enlarge the window.", width, rows+4))
		c.center(c.height/2+2, muted, "Esc  Back")
		return
	}
	state := fmt.Sprintf("%d ms", intervals[a.speed]/time.Millisecond)
	if a.paused || len(a.codes) == 1 {
		state = "paused"
	}
	c.center(0, accent, fmt.Sprintf("%s     %02d / %02d     %s", a.kind, a.index+1, len(a.codes), state))
	x0, y0 := (c.width-code.GetWidth())/2, (c.height-(code.GetHeight()+1)/2)/2
	color := func(x, y int) tcell.Color {
		if y < code.GetHeight() && code.Get(x, y) {
			return tcell.ColorBlack
		}
		return tcell.ColorWhite
	}
	for y := 0; y < code.GetHeight(); y += 2 {
		for x := 0; x < code.GetWidth(); x++ {
			style := tcell.StyleDefault.Foreground(color(x, y)).Background(color(x, y+1))
			c.SetContent(x0+x, y0+y/2, '▀', nil, style)
		}
	}
	c.center(c.height-1, muted, "Space Pause / play   ← → Step   + − Speed   Esc Back")
}
