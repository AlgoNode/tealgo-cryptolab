package portable

import (
	"bytes"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"image"
	"strconv"
	"strings"

	"github.com/makiuchi-d/gozxing"
	multiqr "github.com/makiuchi-d/gozxing/multi/qrcode"
	"github.com/makiuchi-d/gozxing/qrcode"
)

const (
	ChunkSize = 512
	MaxFrames = 64
)

var alphabet = base32.StdEncoding.WithPadding(base32.NoPadding)

func transferID(kind string, raw []byte) string {
	h := sha256.New()
	fmt.Fprintf(h, "CLW1:%s:", strings.ToUpper(kind))
	h.Write(raw)
	return alphabet.EncodeToString(h.Sum(nil))
}

func SplitFrames(kind string, raw []byte) []string {
	id := transferID(kind, raw)
	frames := make([]string, (len(raw)+ChunkSize-1)/ChunkSize)
	for i := range frames {
		chunk := raw[i*ChunkSize : min(len(raw), (i+1)*ChunkSize)]
		frames[i] = fmt.Sprintf("CLW1:%s:%s:%d:%d:%s", strings.ToUpper(kind), id, i+1, len(frames), alphabet.EncodeToString(chunk))
	}
	return frames
}

// FrameSet is shared by the batch reader and the live camera. Repeated
// captures of a stationary code never advance the progress counter.
type FrameSet struct {
	Kind, id string
	Parts    [][]byte
	Count    int
}

func (set *FrameSet) Add(line string) error {
	invalid := errors.New("invalid QR frame")
	if len(line) > 1024 {
		return invalid
	}
	f := strings.Split(line, ":")
	if len(f) != 6 || f[0] != "CLW1" || f[1] != strings.ToUpper(set.Kind) || len(f[2]) != 52 {
		return invalid
	}
	n, e1 := strconv.Atoi(f[3])
	total, e2 := strconv.Atoi(f[4])
	if e1 != nil || e2 != nil || total > MaxFrames || n < 1 || n > total {
		return invalid
	}
	b, err := alphabet.DecodeString(f[5])
	if err != nil || len(b) == 0 || len(b) > ChunkSize || (n < total && len(b) != ChunkSize) || alphabet.EncodeToString(b) != f[5] {
		return invalid
	}
	if set.Parts == nil {
		set.Parts = make([][]byte, total)
		set.id = f[2]
	}
	if set.id != f[2] || len(set.Parts) != total {
		return errors.New("mixed QR transfers")
	}
	if prev := set.Parts[n-1]; prev != nil {
		if !bytes.Equal(prev, b) {
			return errors.New("conflicting QR frames")
		}
		return nil
	}
	set.Parts[n-1] = b
	set.Count++
	return nil
}
func (set *FrameSet) Payload() ([]byte, error) {
	for i, b := range set.Parts {
		if b == nil {
			return nil, fmt.Errorf("missing QR frame %d of %d", i+1, len(set.Parts))
		}
	}
	raw := bytes.Join(set.Parts, nil)
	if set.id != transferID(set.Kind, raw) {
		return nil, errors.New("QR checksum mismatch")
	}
	return raw, nil
}
func DecodeQR(im image.Image) (text string, err error) {
	bitmap, err := gozxing.NewBinaryBitmapFromImage(im)
	if err != nil {
		return "", err
	}
	// The multi-reader tries triples of possible corners. Bound its work
	// on cluttered input. ZXing's callback has no cancellation return.
	limit := errors.New("too many QR corner candidates")
	defer func() {
		if caught := recover(); caught != nil {
			if caught != limit {
				panic(caught)
			}
			text, err = "", limit
		}
	}()
	points := 0
	hints := map[gozxing.DecodeHintType]interface{}{
		gozxing.DecodeHintType_NEED_RESULT_POINT_CALLBACK: gozxing.ResultPointCallback(func(gozxing.ResultPoint) {
			points++
			if points > 32 {
				panic(limit)
			}
		}),
	}
	reader := qrcode.NewQRCodeReader()
	result, err := reader.Decode(bitmap, hints)
	if err != nil {
		result, err = reader.Decode(bitmap, map[gozxing.DecodeHintType]interface{}{gozxing.DecodeHintType_PURE_BARCODE: true})
		if err != nil {
			// Dense signatures sometimes contain an extra finder-like pattern.
			// Try alternative corner triples and require a unique decode.
			points = 0
			if codes, e := multiqr.NewQRCodeMultiReader().DecodeMultiple(bitmap, hints); e == nil && len(codes) == 1 {
				return codes[0].GetText(), nil
			}
			return "", errors.New("unreadable QR code")
		}
	}
	return result.GetText(), nil
}

func EncodeQR(frame string, size int) (*gozxing.BitMatrix, error) {
	return qrcode.NewQRCodeWriter().Encode(frame, gozxing.BarcodeFormat_QR_CODE, size, size, map[gozxing.EncodeHintType]interface{}{gozxing.EncodeHintType_ERROR_CORRECTION: "M"})
}
