package agent

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"image"
	"image/png"
	"math"
	"testing"

	"github.com/iodesystems/agentkit/llm"
)

// The per-kind pricing is llm.PartTokens' (llm/parttokens_test.go); these
// tests guard agent's use of it.

func wav(secs, byteRate int) []byte {
	data := secs * byteRate
	b := []byte("RIFF\x00\x00\x00\x00WAVEfmt ")
	fmtc := make([]byte, 4+16)
	binary.LittleEndian.PutUint32(fmtc[0:4], 16)
	binary.LittleEndian.PutUint16(fmtc[4:6], 1)
	binary.LittleEndian.PutUint16(fmtc[6:8], 1)
	binary.LittleEndian.PutUint32(fmtc[8:12], uint32(byteRate/2))
	binary.LittleEndian.PutUint32(fmtc[12:16], uint32(byteRate))
	binary.LittleEndian.PutUint16(fmtc[16:18], 2)
	binary.LittleEndian.PutUint16(fmtc[18:20], 16)
	b = append(b, fmtc...)
	b = append(b, "data"...)
	b = binary.LittleEndian.AppendUint32(b, uint32(data))
	return append(b, make([]byte, data)...)
}

func pngPart(t *testing.T, w, h int) llm.ContentPart {
	t.Helper()
	var b bytes.Buffer
	if err := png.Encode(&b, image.NewGray(image.Rect(0, 0, w, h))); err != nil {
		t.Fatal(err)
	}
	return llm.ImageData("image/png", b.Bytes())
}

// Every media part goes through messageTokens, so the Shaper and the Session
// count it the same way.
func TestMessageTokens_CountsEveryMediaKind(t *testing.T) {
	m := llm.Message{Role: "user", Parts: []llm.ContentPart{
		llm.TextPart("x"),
		llm.PDFData("a.pdf", []byte("%PDF-1.4 << /Type /Page >>")),
		llm.AudioData("wav", wav(1, 32000)),
		llm.VideoPart("https://x/v.mp4"),
	}}
	got := messageTokens(CharsByThree{}, m)
	if min := llm.PDFPageTokenEstimate + llm.AudioTokensPerSecond + llm.VideoURLTokenEstimate; got < min {
		t.Fatalf("tokens = %d, want >= %d", got, min)
	}
	if (&Shaper{Estimate: CharsByThree{}}).tokens([]llm.Message{m}) != got {
		t.Fatal("Shaper.tokens and messageTokens disagree")
	}
}

// A MediaEstimator prices images for its endpoint; a plain estimator prices
// them as the dearest known formula. Both count a base64 image by its pixels.
func TestMessageTokens_MediaEstimatorPicksTheFormula(t *testing.T) {
	m := llm.Message{Role: "user", Parts: []llm.ContentPart{pngPart(t, 1568, 1568)}}
	role := CharsByThree{}.Estimate("user")
	for name, c := range map[string]struct {
		est  TokenEstimator
		want int
	}{
		"plain":           {CharsByThree{}, 3136},
		"claude standard": {MediaEstimator{Dialect: llm.DialectAnthropic, Model: "claude-haiku-4-5"}, 1521},
		"claude high-res": {MediaEstimator{Model: "claude-opus-4-7"}, 3136},
		"gpt-4o":          {MediaEstimator{Dialect: llm.DialectOpenAI, Model: "gpt-4o"}, 765},
	} {
		if got := messageTokens(c.est, m) - role; got != c.want {
			t.Errorf("%s: image = %d, want %d", name, got, c.want)
		}
		s := &Session{Estimate: c.est}
		if s.estimateTokens([]llm.Message{m}) != messageTokens(c.est, m) {
			t.Errorf("%s: Session.estimateTokens disagrees", name)
		}
	}
}

// imageHeavy is six user turns, each a short line and a 1568x1568 screenshot,
// and a last question.
func imageHeavy(t *testing.T) *memStore {
	img := pngPart(t, 1568, 1568)
	store := &memStore{}
	for i := 0; i < 6; i++ {
		store.entries = append(store.entries, Entry{ID: fmt.Sprintf("u%d", i), Kind: KindUser,
			Content: "screen", Parts: []llm.ContentPart{llm.TextPart("screen"), img}, CreatedAt: int64(2*i + 1)})
		store.entries = append(store.entries, Entry{ID: fmt.Sprintf("a%d", i), Kind: KindAssistant,
			Content: "noted", CreatedAt: int64(2*i + 2)})
	}
	store.entries = append(store.entries, Entry{ID: "q", Kind: KindUser, Content: "what changed?", CreatedAt: 100})
	return store
}

// The budget counts the pixels: six 1568x1568 images are ~9.1k tokens on
// Claude's standard tier and ~18.8k on its high-resolution tier, so a 14k
// budget folds the second and not the first. Counted at the old flat 1,600 an
// image, the high-res session sat at ~9.6k, under budget, while the provider
// counts ~18.8k.
func TestShaper_ImageHeavyContextFoldsByPixels(t *testing.T) {
	for _, c := range []struct {
		model string
		fold  bool
	}{
		{"claude-haiku-4-5", false},
		{"claude-opus-4-7", true},
	} {
		store := imageHeavy(t)
		sh := &Shaper{
			Store:    store,
			Estimate: MediaEstimator{Dialect: llm.DialectAnthropic, Model: c.model},
			Runner:   &scriptRunner{turns: [][]llm.StreamChunk{{{Content: "SUMMARY"}}, {{Content: "SUMMARY2"}}}},
			Policy:   ShaperPolicy{BudgetTokens: 14000, LODHeadroomTokens: -1, PreserveLastMessages: 1},
		}
		if _, err := sh.Build(context.Background(), "s", "sys"); err != nil {
			t.Fatalf("%s: %v", c.model, err)
		}
		if got := markerCount(store) > 0; got != c.fold {
			t.Errorf("%s: folded = %v, want %v", c.model, got, c.fold)
		}
	}
}

// The behavior change on the default estimator: a small image is cheap. Six
// 200x200 images are 64 tokens each, not 1,600, so a 4k budget holds them.
func TestShaper_SmallImagesNoLongerCountAsTheCap(t *testing.T) {
	img := pngPart(t, 200, 200)
	store := &memStore{}
	for i := 0; i < 6; i++ {
		store.entries = append(store.entries, Entry{ID: fmt.Sprintf("u%d", i), Kind: KindUser,
			Content: "icon", Parts: []llm.ContentPart{llm.TextPart("icon"), img}, CreatedAt: int64(i + 1)})
	}
	sh := &Shaper{
		Store:  store,
		Runner: &scriptRunner{turns: [][]llm.StreamChunk{{{Content: "SUMMARY"}}}},
		Policy: ShaperPolicy{BudgetTokens: 4000, LODHeadroomTokens: -1, PreserveLastMessages: 1},
	}
	if _, err := sh.Build(context.Background(), "s", "sys"); err != nil {
		t.Fatal(err)
	}
	if n := markerCount(store); n != 0 {
		t.Fatalf("six 200x200 images folded under a 4k budget (%d markers)", n)
	}
}

type panickyEstimator struct{ CharsByThree }

func (panickyEstimator) EstimatePart(llm.ContentPart) int { panic("estimator bug") }

type hugeEstimator struct{ CharsByThree }

func (hugeEstimator) EstimatePart(llm.ContentPart) int { return 1 << 62 }

// A persisted part whose estimator panics must not kill every later build: it
// counts partPanicTokens.
func TestPartTokens_EstimatorPanicCountsHighNotFatal(t *testing.T) {
	m := llm.Message{Role: "user", Parts: []llm.ContentPart{llm.VideoPart("https://x/v.mp4")}}
	if got, want := messageTokens(panickyEstimator{}, m), partPanicTokens+(CharsByThree{}).Estimate("user"); got != want {
		t.Fatalf("tokens = %d, want %d", got, want)
	}
}

// Two parts of 2^62 wrapped the sum negative ("fits"); it saturates.
func TestMessageTokens_SaturatesInsteadOfWrapping(t *testing.T) {
	p := llm.VideoPart("https://x/v.mp4")
	m := llm.Message{Role: "user", Parts: []llm.ContentPart{p, p, p}}
	if got := messageTokens(hugeEstimator{}, m); got != math.MaxInt {
		t.Fatalf("message = %d, want MaxInt", got)
	}
	sh := &Shaper{Estimate: hugeEstimator{}}
	if got := sh.tokens([]llm.Message{m, m}); got != math.MaxInt {
		t.Fatalf("shaper = %d, want MaxInt", got)
	}
	s := &Session{Estimate: hugeEstimator{}}
	if got := s.estimateTokens([]llm.Message{m, m}); got != math.MaxInt {
		t.Fatalf("session = %d, want MaxInt", got)
	}
}
