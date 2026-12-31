package ledger_test

import (
	"testing"

	_ "github.com/AlgoNode/tealgo-cryptolab/internal/nofallback"
)

// must returns the result of a call that has to succeed.
func must[T any](t *testing.T) func(v T, err error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}
