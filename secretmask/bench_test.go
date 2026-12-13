package secretmask

// The cost of the forms: every form is a candidate at the positions its
// first byte starts, so more forms (the base64 shifts, JSON escaping) make
// a write slower. Measured, not guessed: a 64 KiB write with 20 values.

import (
	"bytes"
	"encoding/base64"
	"math/rand/v2"
	"testing"
)

func benchValues(r *rand.ChaCha8) []string {
	const alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"
	vs := make([]string, 20)
	for i := range vs {
		b := make([]byte, 32+i)
		for j := range b {
			b[j] = alpha[r.Uint64()%uint64(len(alpha))]
		}
		vs[i] = string(b)
	}
	return vs
}

func benchWrite(b *testing.B, text []byte, vs []string) {
	m := New(vs)
	s := m.Stream()
	b.SetBytes(int64(len(text)))
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		s.Write(text)
	}
}

// BenchmarkStreamWrite64KiB20Secrets: log-like text, and a base64 blob
// (the worst case for the base64 forms: every byte starts several).
func BenchmarkStreamWrite64KiB20Secrets(b *testing.B) {
	r := rand.NewChaCha8([32]byte{1})
	vs := benchValues(r)
	var logText bytes.Buffer
	for logText.Len() < 64<<10 {
		logText.WriteString("2026-12-13T10:00:00Z INFO build step 42 compiled pkg/foo in 1.2s (cache miss)\n")
	}
	raw := make([]byte, 48<<10)
	for i := range raw {
		raw[i] = byte(r.Uint64())
	}
	blob := []byte(base64.StdEncoding.EncodeToString(raw))
	b.Run("log", func(b *testing.B) { benchWrite(b, logText.Bytes()[:64<<10], vs) })
	b.Run("base64", func(b *testing.B) { benchWrite(b, blob[:64<<10], vs) })
}
