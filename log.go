package cryptolab

import (
	"errors"
	"slices"
	"sync/atomic"

	"golang.org/x/mod/sumdb/tlog"
)

const MaxLogSize = 1 << 20

// Log is an in-memory RFC 6962 proof builder. Its zero value is empty.
// The contract accepts only nonempty checkpoints.
// A value copy is an independent snapshot. Separate copies may append
// concurrently. Synchronize access to the same Log when writing.
type Log struct {
	size   int64
	hashes []tlog.Hash
	tail   *atomic.Int64 // first unclaimed index in this backing array
}

func (l *Log) Size() uint64 { return uint64(l.size) }

func (l *Log) read(indices []int64) ([]tlog.Hash, error) {
	out := make([]tlog.Hash, len(indices))
	for i, x := range indices {
		if x < 0 || x >= int64(len(l.hashes)) {
			return nil, errors.New("missing log hash")
		}
		out[i] = l.hashes[x]
	}
	return out, nil
}

// Append stores only the entry hash and newly completed subtree hashes.
func (l *Log) Append(entry []byte) error {
	if len(entry) > 1024 || l.size >= MaxLogSize {
		return errors.New("log limit exceeded")
	}
	hashes, err := tlog.StoredHashes(l.size, entry, tlog.HashReaderFunc(l.read))
	if err != nil {
		return err
	}
	// Published hashes are immutable. Only one copy may extend the array
	// at a given offset. Other branches detach on their first divergent
	// append, while a single growing log keeps amortized slice growth.
	start := len(l.hashes)
	end := start + len(hashes)
	if l.tail == nil || end > cap(l.hashes) || !l.tail.CompareAndSwap(int64(start), int64(end)) {
		l.hashes = slices.Clip(l.hashes)
		l.tail = new(atomic.Int64)
		l.tail.Store(int64(end))
	}
	l.hashes = append(l.hashes, hashes...)
	l.size++
	return nil
}

func (l *Log) Root() ([32]byte, error) {
	if l.size == 0 {
		return digest{}, errors.New("empty log")
	}
	return tlog.TreeHash(l.size, tlog.HashReaderFunc(l.read))
}

func packPath(hashes []tlog.Hash) []byte {
	path := make([]byte, 0, len(hashes)*32)
	for _, h := range hashes {
		path = append(path, h[:]...)
	}
	return path
}

// Inclusion returns a bottom-up proof for a zero-based record index.
func (l *Log) Inclusion(index uint64) ([]byte, error) {
	if index >= l.Size() {
		return nil, errors.New("invalid log index")
	}
	p, err := tlog.ProveRecord(l.size, int64(index), tlog.HashReaderFunc(l.read))
	return packPath(p), err
}

// Consistency proves the prefix at oldSize against the current tree.
func (l *Log) Consistency(oldSize uint64) ([]byte, error) {
	if oldSize == 0 || oldSize > l.Size() {
		return nil, errors.New("invalid prefix")
	}
	p, err := tlog.ProveTree(l.size, int64(oldSize), tlog.HashReaderFunc(l.read))
	return packPath(p), err
}

func unpackPath(path []byte) []tlog.Hash {
	out := make([]tlog.Hash, len(path)/32)
	for i := range out {
		copy(out[i][:], path[i*32:])
	}
	return out
}

func VerifyInclusion(root [32]byte, size, index uint64, entry, path []byte) bool {
	return index < size && size <= MaxLogSize && len(entry) <= 1024 && len(path) <= 640 && len(path)%32 == 0 &&
		tlog.CheckRecord(unpackPath(path), int64(size), root, int64(index), tlog.RecordHash(entry)) == nil
}

func VerifyConsistency(oldRoot, newRoot [32]byte, oldSize, newSize uint64, path []byte) bool {
	return oldSize > 0 && oldSize <= newSize && newSize <= MaxLogSize && len(path) <= 672 && len(path)%32 == 0 &&
		tlog.CheckTree(unpackPath(path), int64(newSize), newRoot, int64(oldSize), oldRoot) == nil
}
