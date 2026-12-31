package main

import (
	"bytes"
	"fmt"
	"image"
	"image/draw"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/AlgoNode/tealgo-cryptolab/cmd/clwallet/companion"
	"github.com/AlgoNode/tealgo-cryptolab/cmd/clwallet/internal/portable"
)

func mobileFrames(t *testing.T, seq *companion.Sequence) []string {
	t.Helper()
	var names []string
	for i := seq.Count() - 1; i >= 0; i-- {
		frame, err := seq.Frame(i)
		requireOK(t, err)
		name := fmt.Sprintf("%s/%02d.png", t.TempDir(), i)
		requireOK(t, os.WriteFile(name, frame, 0600))
		names = append(names, name)
	}
	return names
}

func TestPhoneProvisioning(t *testing.T) {
	t.Chdir(t.TempDir())
	pass := bytes.TrimSpace([]byte(testInput))
	k, err := companion.Generate("mldsa65", bytes.Clone(pass))
	requireOK(t, err)
	raw := k.Encrypted()
	requireOK(t, save("device.age", raw))
	run(t, "public", "-key", "device.age", "-passphrase-stdin", "-out", "key.pub")
	names := mobileFrames(t, k.PublicQR())
	decoded, err := scanFrames("public", names)
	requireOK(t, err)
	if !bytes.Equal(decoded, file(t, "key.pub")) {
		t.Fatal("different public key")
	}
	// Drive the live import loop with actual decoded camera results.
	cam := &capture{results: make(chan string, len(names)), done: make(chan error, 1)}
	cam.cancel = func() { close(cam.done) }
	for _, name := range names {
		lines, err := scanFile(name)
		requireOK(t, err)
		cam.results <- lines[0]
	}
	live, err := cam.collect(t.Context(), "public", io.Discard)
	requireOK(t, err)
	if !bytes.Equal(live, decoded) {
		t.Fatal("camera import changed the key")
	}
	reject(t, "qr-import", "-type", "public", "-camera", "0", "-out", "bad", names[0])
	if _, err = companion.OpenKey(raw, []byte("wrong")); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	restored, err := companion.OpenKey(raw, bytes.Clone(pass))
	requireOK(t, err)
	if !bytes.Equal(restored.Encrypted(), raw) {
		t.Fatal("recovery changed key")
	}
}

// Feed the same padded luminance plane as CameraX, in reverse order and with
// duplicates. The returned approvals are consumed by the ordinary CLI.
func mobileApproval(t *testing.T, profile, request, key, id string) string {
	t.Helper()
	device, err := companion.OpenPolicy(file(t, profile))
	requireOK(t, err)
	scanner := device.Scanner()
	if _, err = scanner.Scan([]byte{0}, 1280, 720, 1280); err == nil {
		t.Fatal("short plane")
	}
	raw := file(t, request)
	frames := portable.SplitFrames("request", raw)
	var pay *companion.Payment
	for i := len(frames) - 1; i >= 0; i-- {
		code, err := portable.EncodeQR(frames[i], 720)
		requireOK(t, err)
		plane := image.NewGray(image.Rect(0, 0, 736, 720))
		draw.Draw(plane, image.Rect(0, 0, 720, 720), code, image.Point{}, draw.Src)
		pay, err = scanner.Scan(plane.Pix, 720, 720, plane.Stride)
		requireOK(t, err)
		if i != 0 {
			if pay != nil {
				t.Fatal("accepted incomplete request")
			}
			_, err = scanner.Scan(plane.Pix, 720, 720, plane.Stride)
			requireOK(t, err)
			if scanner.Count() != len(frames)-i {
				t.Fatal("duplicate changed progress")
			}
		}
	}
	if pay == nil || pay.ID() != id || pay.Amount() != "0.123456" || strings.Contains(pay.Note(), "\x1b") {
		t.Fatal("payment review mismatch")
	}
	if _, err = pay.Sign(file(t, key), []byte("unused"), "wrong"); err == nil {
		t.Fatal("signed wrong payment")
	}
	approval, err := pay.Sign(file(t, key), bytes.TrimSpace([]byte(testInput)), id)
	requireOK(t, err)
	names := mobileFrames(t, approval.QR())
	name := profile + "-phone-" + key + ".json"
	run(t, append([]string{"qr-import", "-wallet", profile, "-type", "approval", "-request", request, "-out", name}, names...)...)
	if !bytes.Equal(file(t, name), approval.Data()) {
		t.Fatal("approval changed in transit")
	}
	t.Logf("mobile owner %d received %d request frames and returned %d approval frames", approval.Owner(), len(frames), len(names))
	return name
}
