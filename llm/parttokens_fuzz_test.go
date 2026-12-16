package llm

// parttokens_fuzz_test.go — hostile payloads through PartTokens. A part is
// persisted, so a panic or a wrapped count here is not one bad request: every
// later estimate of the session reads the same bytes again.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"math"
	"testing"
)

// mp4Box64 is ftyp + a top-level box of typ whose 64-bit size field says size,
// with no payload behind it: the reviewer's crash input.
func mp4Box64(typ string, size uint64) []byte {
	b := binary.BigEndian.AppendUint32(nil, 16)
	b = append(b, "ftypisom\x00\x00\x02\x00"...)
	b = binary.BigEndian.AppendUint32(b, 1)
	b = append(b, typ...)
	return binary.BigEndian.AppendUint64(b, size)
}

// mvhdV1 is moov/mvhd version 1 with a 64-bit duration at scale.
func mvhdV1(scale uint32, dur uint64) []byte {
	p := make([]byte, 32)
	p[0] = 1
	binary.BigEndian.PutUint32(p[20:24], scale)
	binary.BigEndian.PutUint64(p[24:32], dur)
	mvhd := append(binary.BigEndian.AppendUint32(nil, uint32(8+len(p))), "mvhd"...)
	mvhd = append(mvhd, p...)
	moov := append(binary.BigEndian.AppendUint32(nil, uint32(8+len(mvhd))), "moov"...)
	return append(moov, mvhd...)
}

func noPanicTokens(t *testing.T, p ContentPart) int {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("PartTokens panicked: %v", r)
		}
	}()
	return PartTokens(p, noHints)
}

// A 64-bit box size near MaxUint64 wrapped off+size and sliced end < start.
// It must be no duration (the size fallback), never a panic.
func TestPartTokens_MP4BoxSizeNearMaxUint64DoesNotPanic(t *testing.T) {
	for _, size := range []uint64{math.MaxUint64, math.MaxUint64 - 15, math.MaxUint64 - 7, 1 << 63, 17, 1 << 40} {
		for _, typ := range []string{"moov", "mdat"} {
			raw := mp4Box64(typ, size)
			// 32 bytes at 128 kbps: one token, the size fallback's floor.
			if got, want := noPanicTokens(t, AudioData("m4a", raw)), 1; got != want {
				t.Errorf("audio %s size %d = %d, want %d (by size)", typ, size, got, want)
			}
			if got, want := noPanicTokens(t, VideoData("video/mp4", raw)), VideoTokensPerSecond; got != want {
				t.Errorf("video %s size %d = %d, want %d (by size)", typ, size, got, want)
			}
		}
	}
	// The same lie one level down, in moov's children.
	moov := append(binary.BigEndian.AppendUint32(nil, 8+16), "moov"...)
	moov = append(moov, mp4Box64("mvhd", math.MaxUint64-15)[16:]...)
	noPanicTokens(t, VideoData("video/mp4", moov))
}

// A header duration of 2^58 s at scale 1 overflowed the float→int conversion
// and came out as the floor. It must count at the cap: high, not low.
func TestPartTokens_AbsurdDurationCountsAtTheCapNotTheFloor(t *testing.T) {
	for _, dur := range []uint64{1 << 40, 1 << 58, 1 << 62, math.MaxUint64 - 1} {
		raw := mvhdV1(1, dur)
		if got, want := noPanicTokens(t, AudioData("m4a", raw)), maxMediaSeconds*AudioTokensPerSecond; got != want {
			t.Errorf("audio dur %d = %d, want %d", dur, got, want)
		}
		if got, want := noPanicTokens(t, VideoData("video/mp4", raw)), maxMediaSeconds*VideoTokensPerSecond; got != want {
			t.Errorf("video dur %d = %d, want %d", dur, got, want)
		}
	}
	// Under the cap, the header's own number.
	if got, want := noPanicTokens(t, VideoData("video/mp4", mvhdV1(1, 3600))), 3600*VideoTokensPerSecond; got != want {
		t.Errorf("an hour = %d, want %d", got, want)
	}
}

// A byte rate of 1 made 5 MB of WAV two months long; it is read at
// wavMinByteRate. A real low rate (GSM 6.10, 1,625 B/s) is believed.
func TestPartTokens_WAVByteRateIsFlooredNotBelieved(t *testing.T) {
	b := wav(1, 32000)
	binary.LittleEndian.PutUint32(b[28:32], 1)
	if got, want := noPanicTokens(t, AudioData("wav", b)), 32000/wavMinByteRate*AudioTokensPerSecond; got != want {
		t.Errorf("byte rate 1 = %d, want %d", got, want)
	}
	if got, want := noPanicTokens(t, AudioData("wav", wav(4, 1625))), 4*AudioTokensPerSecond; got != want {
		t.Errorf("gsm = %d, want %d", got, want)
	}
}

// pdfPages caps at maxPDFPages.
func TestPDFPages_Capped(t *testing.T) {
	if got := pdfPages(bytes.Repeat([]byte("/Type /Page "), maxPDFPages+3)); got != maxPDFPages {
		t.Fatalf("pages = %d, want the cap %d", got, maxPDFPages)
	}
}

// The PDF count is cached by the whole URI's hash: a second estimate does not
// rescan, and two PDFs of one length with different page counts do not share
// an entry.
func TestPartTokens_PDFCountIsCachedByTheWholeURI(t *testing.T) {
	pad := func(n int) []byte {
		b := pdfWithPages(n)
		return append(b, bytes.Repeat([]byte(" "), pdfCacheMinBytes-len(b))...)
	}
	a, b := pad(2), pad(5)
	if len(a) != len(b) {
		t.Fatal("fixture: lengths differ")
	}
	pa, pb := PDFData("a.pdf", a), PDFData("b.pdf", b)
	if got := PartTokens(pa, noHints); got != 2*PDFPageTokenEstimate {
		t.Fatalf("a = %d", got)
	}
	if got := PartTokens(pb, noHints); got != 5*PDFPageTokenEstimate {
		t.Fatalf("b = %d (shared a's entry?)", got)
	}
	key := func(p ContentPart) [32]byte { return sha256.Sum256([]byte(p.File.FileData)) }
	if n, ok := pdfCache.get(key(pa)); !ok || n != 2 {
		t.Fatalf("a not cached: %d %v", n, ok)
	}
	// A planted entry is what a hit returns: the scan did not run again.
	pdfCache.mu.Lock()
	pdfCache.m[key(pa)] = 7
	pdfCache.mu.Unlock()
	if got := PartTokens(pa, noHints); got != 7*PDFPageTokenEstimate {
		t.Fatalf("second estimate = %d, want the cached 7 pages", got)
	}
	// Bounded.
	for i := 0; i < pdfCacheSize+10; i++ {
		pdfCache.put([32]byte{byte(i), byte(i >> 8), 1}, i)
	}
	pdfCache.mu.Lock()
	n, o := len(pdfCache.m), len(pdfCache.order)
	pdfCache.mu.Unlock()
	if n > pdfCacheSize || o > pdfCacheSize {
		t.Fatalf("cache holds %d/%d, cap %d", n, o, pdfCacheSize)
	}
}

// fuzzParts: no panic, and a media part is never free (a text file may be
// empty, so it is only never negative).
func fuzzParts(t *testing.T, mk func([]byte) ContentPart, b []byte) {
	for _, m := range []string{"", "claude-opus-4-7", "claude-3-5-sonnet", "gpt-4o", "gpt-6", "o1", "gpt-5.4"} {
		h := PartTokenHints{Model: m}
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("panic (model %q): %v", m, r)
				}
			}()
			p := mk(b)
			if n := PartTokens(p, h); n < 0 || n == 0 && p.Type != "file" || n == 0 && len(b) > 0 {
				t.Fatalf("tokens = %d (model %q), want > 0", n, m)
			}
		}()
	}
}

func FuzzPartTokensMP4(f *testing.F) {
	f.Add(mp4Box64("moov", math.MaxUint64-15))
	f.Add(mp4Box64("moov", 1<<63))
	f.Add(mvhdV1(1, 1<<58))
	f.Add(mvhdV1(0, 1))
	f.Add(mp4(3, 64))
	f.Fuzz(func(t *testing.T, b []byte) {
		fuzzParts(t, func(b []byte) ContentPart { return AudioData("m4a", b) }, b)
		fuzzParts(t, func(b []byte) ContentPart { return VideoData("video/mp4", b) }, b)
	})
}

func FuzzPartTokensWAV(f *testing.F) {
	f.Add(wav(1, 32000))
	short := wav(1, 8)
	binary.LittleEndian.PutUint32(short[40:44], 0xFFFFFFFF)
	f.Add(short)
	f.Add([]byte("RIFF\x00\x00\x00\x00WAVEfmt \xff\xff\xff\xff"))
	f.Add([]byte("RIFF\x00\x00\x00\x00WAVEdata\x00\x00\x00\x80"))
	f.Fuzz(func(t *testing.T, b []byte) {
		fuzzParts(t, func(b []byte) ContentPart { return AudioData("wav", b) }, b)
	})
}

func FuzzPartTokensPDF(f *testing.F) {
	f.Add(pdfWithPages(3))
	f.Add([]byte("%PDF-1.5 /Type/Page /Type /Pages /Type\n/Page\x00"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		fuzzParts(t, func(b []byte) ContentPart { return PDFData("x.pdf", b) }, b)
		fuzzParts(t, func(b []byte) ContentPart { return FileData("text/plain", "x.txt", b) }, b)
	})
}

func FuzzPartTokensImage(f *testing.F) {
	f.Add([]byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x7f\xff\xff\xff\x7f\xff\xff\xff\x08\x00\x00\x00\x00"))
	f.Add([]byte("RIFF\x00\x00\x00\x00WEBPVP8X\x0a\x00\x00\x00\x00\x00\x00\x00\xff\xff\xff\xff\xff\xff"))
	f.Add([]byte("RIFF\x00\x00\x00\x00WEBPVP8L\x05\x00\x00\x00\x2f\xff\xff\xff\xff"))
	f.Add([]byte("RIFF\x00\x00\x00\x00WEBPVP8 \x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\xff\xff"))
	f.Add([]byte("\xff\xd8\xff\xc0\x00\x11\x08\xff\xff\xff\xff\x03"))
	f.Add([]byte("GIF89a\xff\xff\xff\xff"))
	f.Fuzz(func(t *testing.T, b []byte) {
		enc := base64.StdEncoding.EncodeToString(b)
		fuzzParts(t, func([]byte) ContentPart { return ImagePart("data:image/png;base64," + enc) }, b)
		fuzzParts(t, func([]byte) ContentPart { return ImagePart("data:image/png;base64," + string(b)) }, b)
		for _, d := range []string{"", "low", "high", "original"} {
			if len(b) >= 8 {
				w, h := int(binary.BigEndian.Uint32(b[0:4])), int(binary.BigEndian.Uint32(b[4:8]))
				for _, m := range []string{"", "claude-opus-4-7", "gpt-4o", "gpt-6", "gpt-4o-mini"} {
					if n := ImageTokens(w, h, d, PartTokenHints{Model: m}); n <= 0 {
						t.Fatalf("ImageTokens(%d, %d, %q, %q) = %d", w, h, d, m, n)
					}
				}
			}
		}
	})
}
