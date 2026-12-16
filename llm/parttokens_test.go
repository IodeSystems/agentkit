package llm

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"image"
	"image/jpeg"
	pngenc "image/png"
	"math/rand"
	"strings"
	"testing"
)

func pngBytes(t *testing.T, w, h int, noise bool) []byte {
	t.Helper()
	img := image.NewGray(image.Rect(0, 0, w, h))
	if noise {
		r := rand.New(rand.NewSource(1))
		r.Read(img.Pix)
	}
	var b bytes.Buffer
	if err := pngenc.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// The headline number: a 1568x1568 screenshot under each provider's published
// formula. Claude standard tier downscales to 1092x1092 (39x39 patches); the
// high-resolution tier keeps it (56x56); gpt-4o's tiles shrink it to 768x768
// (2x2 tiles); gpt-5.4 counts 49x49 32px patches at 1.2; unknown is the most.
func TestPartTokens_1568SquarePNGPerDialect(t *testing.T) {
	p := ImageData("image/png", pngBytes(t, 1568, 1568, false))
	for _, c := range []struct {
		name   string
		h      PartTokenHints
		detail string
		want   int
	}{
		{"claude standard", PartTokenHints{Dialect: DialectAnthropic, Model: "claude-haiku-4-5-20251001"}, "", 1521},
		{"claude high-res", PartTokenHints{Dialect: DialectAnthropic, Model: "claude-opus-4-7"}, "", 3136},
		{"claude via openrouter", PartTokenHints{Dialect: DialectOpenRouter, Model: "anthropic/claude-sonnet-4-5"}, "", 1521},
		{"anthropic dialect, no model", PartTokenHints{Dialect: DialectAnthropic}, "", 3136},
		{"gpt-4o high", PartTokenHints{Dialect: DialectOpenAI, Model: "gpt-4o"}, "high", 85 + 4*170},
		{"gpt-4o low", PartTokenHints{Dialect: DialectOpenAI, Model: "gpt-4o"}, "low", 85},
		{"gpt-5.1", PartTokenHints{Model: "gpt-5.1"}, "", 70 + 4*140},
		{"gpt-5.4", PartTokenHints{Model: "gpt-5.4"}, "", 2882},           // ceil(2401*1.2)
		{"gpt-4.1-mini", PartTokenHints{Model: "gpt-4.1-mini"}, "", 3890}, // ceil(2401*1.62)
		{"unknown", PartTokenHints{}, "", 3136},
		{"llama.cpp", PartTokenHints{Dialect: DialectLlamaCpp, Model: "qwen2.5-vl-7b"}, "", 3136},
	} {
		q := p
		q.ImageURL = &ImageURL{URL: p.ImageURL.URL, Detail: c.detail}
		if got := PartTokens(q, c.h); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}

// A big image's base64 is megabytes of text; counting it as text was the
// shim's 350k-token PDF. It must cost what its pixels cost.
func TestPartTokens_BigBase64ImageIsNotCountedAsText(t *testing.T) {
	raw := pngBytes(t, 1400, 1400, true) // noise: ~2 MB that does not compress
	p := ImageData("image/png", raw)
	asText := (len(p.ImageURL.URL) + 2) / 3
	for _, h := range []PartTokenHints{{}, {Model: "claude-opus-4-7"}, {Model: "gpt-4o"}} {
		got := PartTokens(p, h)
		if got > 5000 || got*100 > asText {
			t.Errorf("%+v: %d tokens for an image whose base64 is %d chars (%d as text)", h, got, len(p.ImageURL.URL), asText)
		}
	}
}

// Only the header is decoded: a PNG whose base64 turns to garbage after its
// IHDR chunk is still sized. A whole-payload decode would fail on the garbage
// and price the image as unsized.
func TestPartTokens_ImageSizedFromHeaderAlone(t *testing.T) {
	head := pngBytes(t, 1000, 1000, false)[:63] // signature + IHDR, a multiple of 3
	uri := "data:image/png;base64," + base64.StdEncoding.EncodeToString(head) + strings.Repeat("!", 4096)
	got := PartTokens(ImagePart(uri), PartTokenHints{Model: "claude-haiku-4-5"})
	if want := 36 * 36; got != want { // 1000x1000 fits the standard tier: 1,296
		t.Fatalf("tokens = %d, want %d", got, want)
	}
}

func TestPartTokens_JPEGAndWebPHeaders(t *testing.T) {
	var b bytes.Buffer
	if err := jpeg.Encode(&b, image.NewGray(image.Rect(0, 0, 200, 200)), nil); err != nil {
		t.Fatal(err)
	}
	if got := PartTokens(ImageData("image/jpeg", b.Bytes()), PartTokenHints{Model: "claude-opus-4-7"}); got != 64 {
		t.Errorf("jpeg 200x200 = %d, want 64", got)
	}
	// VP8X: canvas width-1 and height-1 as 24-bit little endian at 24 and 27.
	webp := []byte("RIFF\x00\x00\x00\x00WEBPVP8X\x0a\x00\x00\x00\x00\x00\x00\x00")
	webp = append(webp, 199, 0, 0, 199, 0, 0)
	if got := PartTokens(ImageData("image/webp", webp), PartTokenHints{Model: "claude-opus-4-7"}); got != 64 {
		t.Errorf("webp 200x200 = %d, want 64", got)
	}
}

// The docs' own examples, so a formula drift shows as a named size.
func TestImageTokens_PublishedExamples(t *testing.T) {
	if w, h := claudeResized(1075, 1520, 1568, 1568); w != 924 || h != 1307 {
		t.Errorf("A4 scan resized to %dx%d, want 924x1307", w, h)
	}
	claude := []struct{ w, h, std, high int }{
		{200, 200, 64, 64},
		{1000, 1000, 1296, 1296},
		{1092, 1092, 1521, 1521},
		{1920, 1080, 1560, 2691},
		{2000, 1500, 1564, 3888},
		{3840, 2160, 1560, 4784},
	}
	for _, c := range claude {
		if got := claudeImageTokens(c.w, c.h, false); got != c.std {
			t.Errorf("claude standard %dx%d = %d, want %d", c.w, c.h, got, c.std)
		}
		if got := claudeImageTokens(c.w, c.h, true); got != c.high {
			t.Errorf("claude high-res %dx%d = %d, want %d", c.w, c.h, got, c.high)
		}
	}
	// OpenAI's tile examples (gpt-4o): 1024x1024 high → 765; 2048x4096 → 1105.
	for _, c := range []struct{ w, h, want int }{{1024, 1024, 765}, {2048, 4096, 1105}} {
		if got := openAIImageTokens("gpt-4o", "high", c.w, c.h); got != c.want {
			t.Errorf("gpt-4o %dx%d = %d, want %d", c.w, c.h, got, c.want)
		}
	}
	// A patch budget holds: a 4000x3000 photo at gpt-5.4 high stays within 2,500
	// patches.
	if got := openAIImageTokens("gpt-5.4", "high", 4000, 3000); got > 3000 || got < 2500 {
		t.Errorf("gpt-5.4 high 4000x3000 = %d, want within the 2,500-patch budget x 1.2", got)
	}
}

func TestClaudeHighRes_ReadsTheVersion(t *testing.T) {
	for m, want := range map[string]bool{
		"claude-opus-4-7":                  true,
		"claude-opus-4-8":                  true,
		"claude-opus-5":                    true,
		"claude-sonnet-5-5":                true,
		"claude-haiku-4-5-20251001":        false,
		"claude-opus-4-6":                  false,
		"claude-3-5-sonnet-20241022":       false,
		"anthropic.claude-opus-4-7-v1:0":   true,
		"anthropic.claude-sonnet-4-5-v1:0": false,
		"claude-mythos-preview":            true, // no version: the dearer tier
		"claude-sonnet-4-20250514":         false,
	} {
		if got := claudeHighRes(modelName(m)); got != want {
			t.Errorf("%s: high-res %v, want %v", m, got, want)
		}
	}
}

// An image the client cannot size is the family's cap, not free and not a guess
// below it.
func TestPartTokens_UnsizedImageIsTheCap(t *testing.T) {
	url := ImagePart("https://x/y.png")
	if got := PartTokens(url, PartTokenHints{Model: "claude-haiku-4-5"}); got != 1568 {
		t.Errorf("claude standard url = %d, want the 1,568 cap", got)
	}
	if got := PartTokens(url, PartTokenHints{Model: "claude-opus-4-7"}); got != 4784 {
		t.Errorf("claude high-res url = %d, want 4784", got)
	}
	if got := PartTokens(url, PartTokenHints{Model: "gpt-4o"}); got != 85+8*170 {
		t.Errorf("gpt-4o url = %d, want the 8-tile maximum %d", got, 85+8*170)
	}
	if got := PartTokens(ContentPart{Type: "image_url"}, PartTokenHints{}); got < 4784 {
		t.Errorf("image part with no url = %d, want >= 4784", got)
	}
}

// wav builds a RIFF/WAVE file of secs seconds at byteRate.
func wav(secs, byteRate int) []byte {
	data := secs * byteRate
	b := []byte("RIFF\x00\x00\x00\x00WAVEfmt ")
	fmtc := make([]byte, 4+16)
	binary.LittleEndian.PutUint32(fmtc[0:4], 16)
	binary.LittleEndian.PutUint16(fmtc[4:6], 1) // PCM
	binary.LittleEndian.PutUint16(fmtc[6:8], 1) // mono
	binary.LittleEndian.PutUint32(fmtc[8:12], uint32(byteRate/2))
	binary.LittleEndian.PutUint32(fmtc[12:16], uint32(byteRate))
	binary.LittleEndian.PutUint16(fmtc[16:18], 2)
	binary.LittleEndian.PutUint16(fmtc[18:20], 16)
	b = append(b, fmtc...)
	b = append(b, "data"...)
	b = binary.LittleEndian.AppendUint32(b, uint32(data))
	return append(b, make([]byte, data)...)
}

// mp4 builds ftyp + a big mdat + moov/mvhd (version 0) of secs seconds, moov
// AFTER mdat as a camera writes it.
func mp4(secs int, mdat int) []byte {
	box := func(typ string, body []byte) []byte {
		b := binary.BigEndian.AppendUint32(nil, uint32(8+len(body)))
		return append(append(b, typ...), body...)
	}
	mvhd := make([]byte, 100)
	binary.BigEndian.PutUint32(mvhd[12:16], 1000)
	binary.BigEndian.PutUint32(mvhd[16:20], uint32(secs*1000))
	var out []byte
	out = append(out, box("ftyp", []byte("isom\x00\x00\x02\x00"))...)
	out = append(out, box("mdat", make([]byte, mdat))...)
	return append(out, box("moov", box("mvhd", mvhd))...)
}

func pdfWithPages(n int) []byte {
	var sb strings.Builder
	sb.WriteString("%PDF-1.4\n1 0 obj << /Type /Pages /Count 3 >> endobj\n")
	for i := 0; i < n; i++ {
		sb.WriteString("2 0 obj << /Type /Page /Parent 1 0 R >> endobj\n")
	}
	return []byte(sb.String())
}

var noHints PartTokenHints

// A PDF counts every page at the top of the per-page range plus its image;
// the page TREE ("/Type /Pages") is not a page.
func TestPartTokens_PDFCountsPagesNotThePageTree(t *testing.T) {
	if got, want := PartTokens(PDFData("a.pdf", pdfWithPages(3)), noHints), 3*PDFPageTokenEstimate; got != want {
		t.Fatalf("tokens = %d, want %d", got, want)
	}
}

// A PDF whose page objects sit in compressed object streams shows none; it
// must still count by size, never zero.
func TestPartTokens_PDFWithNoVisiblePagesCountsBySize(t *testing.T) {
	if got := PartTokens(PDFData("", []byte("%PDF-1.5 compressed")), noHints); got != PDFPageTokenEstimate {
		t.Fatalf("small = %d, want one page", got)
	}
	if got := PartTokens(PDFData("", make([]byte, 5*pdfBytesPerPage)), noHints); got != 5*PDFPageTokenEstimate {
		t.Fatalf("big = %d, want five pages", got)
	}
}

// A text file is its text, through the hinted estimator.
func TestPartTokens_TextFileIsItsText(t *testing.T) {
	text := strings.Repeat("x", 300)
	if got := PartTokens(FileData("text/plain", "n.txt", []byte(text)), noHints); got != 100 {
		t.Fatalf("tokens = %d, want 100", got)
	}
	quarter := PartTokenHints{Text: func(s string) int { return len(s) / 4 }}
	if got := PartTokens(FileData("text/plain", "n.txt", []byte(text)), quarter); got != 75 {
		t.Fatalf("with a Text estimator = %d, want 75", got)
	}
}

// A file the client cannot size (by id, or an unknown type) is not free.
func TestPartTokens_UnsizedFileIsOnePage(t *testing.T) {
	for name, p := range map[string]ContentPart{
		"file id": {Type: "file", File: &FileRef{FileID: "file-1"}},
		"docx":    FileData("application/vnd.openxmlformats-officedocument.wordprocessingml.document", "", []byte{1}),
	} {
		if got := PartTokens(p, noHints); got != PDFPageTokenEstimate {
			t.Errorf("%s = %d, want %d", name, got, PDFPageTokenEstimate)
		}
	}
}

// A WAV's duration comes from its header, not its size.
func TestPartTokens_WAVDurationFromHeader(t *testing.T) {
	if got, want := PartTokens(AudioData("wav", wav(2, 32000)), noHints), 2*AudioTokensPerSecond; got != want {
		t.Fatalf("tokens = %d, want %d", got, want)
	}
}

// A streamed WAV says its data chunk is 0xFFFFFFFF bytes; counting that would
// make a 1 s clip cost a day of audio.
func TestPartTokens_StreamedWAVCountsTheBytesPresent(t *testing.T) {
	b := wav(1, 32000)
	binary.LittleEndian.PutUint32(b[40:44], 0xFFFFFFFF)
	if got := PartTokens(AudioData("wav", b), noHints); got != AudioTokensPerSecond {
		t.Fatalf("tokens = %d, want %d", got, AudioTokensPerSecond)
	}
}

// Other containers count by size at 128 kbps; an m4a by its mvhd duration.
func TestPartTokens_AudioDurationFromSizeOrMVHD(t *testing.T) {
	if got, want := PartTokens(AudioData("mp3", make([]byte, 10*audioBytesPerSecond)), noHints), 10*AudioTokensPerSecond; got != want {
		t.Fatalf("mp3 = %d, want %d", got, want)
	}
	// 3 s by its header, though its 1 MB of payload is a minute at 128 kbps.
	if got, want := PartTokens(AudioData("m4a", mp4(3, 1<<20)), noHints), 3*AudioTokensPerSecond; got != want {
		t.Fatalf("m4a = %d, want %d", got, want)
	}
}

// Video by its mvhd duration, else by bytes at 1 Mbps; by URL, a fixed minute.
func TestPartTokens_Video(t *testing.T) {
	if got, want := PartTokens(VideoData("video/webm", make([]byte, 4*videoBytesPerSecond)), noHints), 4*VideoTokensPerSecond; got != want {
		t.Fatalf("webm by size = %d, want %d", got, want)
	}
	if got, want := PartTokens(VideoData("video/mp4", mp4(7, 64)), noHints), 7*VideoTokensPerSecond; got != want {
		t.Fatalf("mp4 by mvhd = %d, want %d", got, want)
	}
	if got := PartTokens(VideoPart("https://x/v.mp4"), noHints); got != VideoURLTokenEstimate {
		t.Fatalf("url = %d, want %d", got, VideoURLTokenEstimate)
	}
}

// A text part is its text, never more.
func TestPartTokens_TextPart(t *testing.T) {
	if got := PartTokens(TextPart(base64.StdEncoding.EncodeToString(make([]byte, 30))), noHints); got != 14 {
		t.Fatalf("text = %d, want 14", got)
	}
}
