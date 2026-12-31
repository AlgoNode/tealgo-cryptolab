package cryptolab

import (
	"fmt"
	"testing"
)

func TestLogSnapshots(t *testing.T) {
	var original Log
	appendEntry := func(t *testing.T, l *Log, entry byte) {
		t.Helper()
		if err := l.Append([]byte{entry}); err != nil {
			t.Fatal(err)
		}
	}
	root := func(l *Log) digest {
		t.Helper()
		h, err := l.Root()
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	for n := 1; n <= 32; n++ {
		appendEntry(t, &original, byte(n))
		checkpoint := root(&original)
		// Each writer starts from the same value copy. Append several times to
		// exercise both in-place growth and new allocations after branching.
		branches := [3]Log{original, original, original}
		t.Run(fmt.Sprintf("prefix-%d", n), func(t *testing.T) {
			for i := range branches {
				t.Run(fmt.Sprint(i), func(t *testing.T) {
					t.Parallel()
					for j := range 5 {
						appendEntry(t, &branches[i], byte(100+10*i+j))
					}
				})
			}
		})
		if original.Size() != uint64(n) || root(&original) != checkpoint {
			t.Fatalf("prefix %d changed", n)
		}
		for i := range branches {
			branch := &branches[i]
			if branch.Size() != uint64(n+5) {
				t.Fatalf("wrong size for branch %d", i)
			}
			h := root(branch)
			proof, err := branch.Consistency(original.Size())
			if err != nil || !VerifyConsistency(checkpoint, h, original.Size(), branch.Size(), proof) {
				t.Fatalf("prefix %d, branch %d inconsistent: %v", n, i, err)
			}
			for j := range 5 {
				index := uint64(n + j)
				path, err := branch.Inclusion(index)
				if err != nil || !VerifyInclusion(h, branch.Size(), index, []byte{byte(100 + 10*i + j)}, path) {
					t.Fatalf("prefix %d, branch %d, entry %d: %v", n, i, index, err)
				}
			}
		}
	}
}
