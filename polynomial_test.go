package cryptolab

import (
	"encoding/binary"
	"testing"
)

func words(v ...uint32) []byte {
	var b []byte
	for _, x := range v {
		b = binary.BigEndian.AppendUint32(b, x)
	}
	return b
}

func TestPolynomial31(t *testing.T) {
	// 2x³ + 7, with two points near the modulus and two near zero.
	p := uint32(Prime31)
	coeff := words(2, 0, 0, 7)
	points := words(p-1, 5, 0, 7, p-2, p-9, 1, 9)
	for _, x := range []uint64{0, 1, 37, Prime31 - 1, Prime31 - 2} {
		want := (2*x%Prime31*x%Prime31*x + 7) % Prime31
		if y, ok := Eval31(coeff, x); !ok || y != want {
			t.Fatal(x, y, want)
		}
		if y, ok := Interpolate31(points, x); !ok || y != want {
			t.Fatal(x, y, want)
		}
	}
	for _, raw := range [][]byte{nil, {1}, make([]byte, 68), words(p, 0), words(1, p)} {
		if _, ok := Eval31(raw, 0); ok {
			t.Fatal("coefficients", raw)
		}
		if _, ok := Interpolate31(raw, 0); ok {
			t.Fatal("points", raw)
		}
	}
	if _, ok := Interpolate31(words(5, 1, 5, 2), 5); ok {
		t.Fatal("repeated x")
	}
	if _, ok := Interpolate31(points, Prime31); ok {
		t.Fatal("coordinate")
	}
	if _, ok := Eval31(coeff, Prime31); ok {
		t.Fatal("coordinate")
	}
}
