package core

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
)

var (
	ErrPrefixNotFrozen = errors.New("append-only guard: prefix not frozen")
	ErrPrefixDrift     = errors.New("append-only guard: frozen prefix SHA-256 drift detected")
	ErrHistoryMutated  = errors.New("append-only guard: existing message history mutated within epoch")
)

// AppendOnlyGuard enforces byte-level immutability of the frozen L0 prefix
// (SystemPrompt + static 4-tool schema) and monotonic append-only message history
// within each epoch.
type AppendOnlyGuard struct {
	mu          sync.RWMutex
	frozen      bool
	prefixHash  string
	strictPanic bool
	epochHashes map[string][]string // sessionKey -> message hashes in current epoch
}

func NewAppendOnlyGuard(strictPanic bool) *AppendOnlyGuard {
	return &AppendOnlyGuard{
		strictPanic: strictPanic,
		epochHashes: make(map[string][]string),
	}
}

// HashBytes returns the lowercase hex SHA-256 digest of data.
func HashBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Freeze records the canonical SHA-256 hash of the L0 prefix bytes.
// Subsequent Freeze calls must match the original hash.
func (g *AppendOnlyGuard) Freeze(prefixBytes []byte) (string, error) {
	h := HashBytes(prefixBytes)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.frozen {
		if g.prefixHash != h {
			err := fmt.Errorf("%w: expected=%s got=%s", ErrPrefixDrift, g.prefixHash, h)
			if g.strictPanic {
				panic(err)
			}
			return "", err
		}
		return g.prefixHash, nil
	}
	g.frozen = true
	g.prefixHash = h
	return h, nil
}

// PrefixHash returns the frozen SHA-256 hash, or empty string if unfrozen.
func (g *AppendOnlyGuard) PrefixHash() string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.prefixHash
}

// VerifyPrefix checks that prefixBytes matches the frozen SHA-256 digest.
func (g *AppendOnlyGuard) VerifyPrefix(prefixBytes []byte) error {
	g.mu.RLock()
	frozen := g.frozen
	expected := g.prefixHash
	strict := g.strictPanic
	g.mu.RUnlock()

	if !frozen {
		return ErrPrefixNotFrozen
	}
	got := HashBytes(prefixBytes)
	if got != expected {
		err := fmt.Errorf("%w: expected=%s got=%s", ErrPrefixDrift, expected, got)
		if strict {
			panic(err)
		}
		return err
	}
	return nil
}

// VerifyAppendOnly ensures that for sessionKey, all previously observed message hashes
// remain byte-identical at their original indices, and records any newly appended hashes.
func (g *AppendOnlyGuard) VerifyAppendOnly(sessionKey string, msgPayloads [][]byte) error {
	g.mu.Lock()
	defer g.mu.Unlock()

	prev := g.epochHashes[sessionKey]
	if len(msgPayloads) < len(prev) {
		err := fmt.Errorf("%w: session=%s shrunk from %d to %d messages", ErrHistoryMutated, sessionKey, len(prev), len(msgPayloads))
		if g.strictPanic {
			panic(err)
		}
		return err
	}

	for i := range prev {
		got := HashBytes(msgPayloads[i])
		if got != prev[i] {
			err := fmt.Errorf("%w: session=%s index=%d expected=%s got=%s", ErrHistoryMutated, sessionKey, i, prev[i], got)
			if g.strictPanic {
				panic(err)
			}
			return err
		}
	}

	if len(msgPayloads) > len(prev) {
		next := make([]string, len(msgPayloads))
		copy(next, prev)
		for i := len(prev); i < len(msgPayloads); i++ {
			next[i] = HashBytes(msgPayloads[i])
		}
		g.epochHashes[sessionKey] = next
	}
	return nil
}

// ResetEpoch clears the recorded message history for sessionKey when rotating to a new epoch.
func (g *AppendOnlyGuard) ResetEpoch(sessionKey string) {
	g.mu.Lock()
	delete(g.epochHashes, sessionKey)
	g.mu.Unlock()
}
