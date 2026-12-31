package cryptolab

import (
	"crypto/sha256"
	"math"
	"math/big"
	"testing"
)

func TestFill(t *testing.T) {
	var chain [33][32]byte
	terminal := sha256.Sum256([]byte("public chain fixture"))
	Fill(chain[:], terminal)
	if chain[32] != terminal {
		t.Fatal("wrong terminal")
	}
	for i := 1; i < len(chain); i++ {
		if sha256.Sum256(chain[i][:]) != chain[i-1] {
			t.Fatalf("bad link %d", i)
		}
	}
}

func TestWins(t *testing.T) {
	const max = math.MaxUint64
	for _, odds := range [][2]uint64{{0, 1}, {1, 1}, {1, 2}, {1, 3}, {1, 1000}, {max - 1, max}, {max, max}, {0, 0}, {2, 1}} {
		num, den := odds[0], odds[1]
		for _, score := range []uint64{0, 1, max / 3, max/3 + 1, max / 2, max/2 + 1, max - 1, max} {
			left := new(big.Int).Mul(new(big.Int).SetUint64(score), new(big.Int).SetUint64(den))
			right := new(big.Int).Lsh(new(big.Int).SetUint64(num), 64)
			want := den != 0 && num <= den && left.Cmp(right) < 0
			if Wins(score, num, den) != want {
				t.Errorf("score %d at %d/%d: want %v", score, num, den, want)
			}
		}
	}
}
