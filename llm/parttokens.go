package llm

// parttokens.go — what one content part costs in prompt tokens, by kind, before
// the request is sent.
//
// No provider reports a part's cost ahead of the request, and a base64 payload's
// LENGTH says nothing about it: a 1 MB screenshot is ~1.3M characters of
// base64 and costs Claude at most 4,784 tokens. Counting the characters (what
// the Messages-API shim's EstimateTokens did, and what any len(json)/4 estimate
// does) overcounts media a hundredfold; counting a part as a flat 85 or as 0
// (what a hand-rolled gate does for audio, video and files) undercounts it. So
// each kind is priced from what decides its cost:
//
//	image  its pixel dimensions, read from the header (image.DecodeConfig for
//	       png/jpeg/gif, the chunk header for webp; no pixels are decoded),
//	       through the provider's PUBLISHED formula (claudeImageTokens,
//	       openAIImageTokens). An image the client cannot size (a URL, an
//	       unreadable header) counts as unsizedImageTokens: Claude's tier cap,
//	       or a large photo or a long strip, whichever OpenAI charges more for.
//	audio  its duration: the WAV header, the mp4/m4a mvhd box, else the size at
//	       128 kbps; times AudioTokensPerSecond.
//	video  its duration (mvhd, else the size at 1 Mbps) times
//	       VideoTokensPerSecond; by URL, VideoURLTokenEstimate.
//	file   a PDF by its page objects (else its size), each page
//	       PDFPageTokenEstimate; text/json/xml by its text; anything else one
//	       PDF page.
//
// Which formula applies comes from PartTokenHints: the model id first (an
// OpenRouter "anthropic/claude-…" is priced as Claude whatever the dialect),
// then the dialect. With neither known the image counts as the MOST any formula
// here charges for it, on purpose: an estimate that is too low folds too late
// and the provider refuses the request (agent.TokenEstimator, "The error must
// point UP").
//
// The decode is streaming: an image reads only its header (a few KB of base64
// for png/gif/webp; jpeg reads to its SOF marker, after any EXIF block), not the
// whole payload. Audio, video and PDF decode their payload in full: O(size) per
// estimate. Not measured to matter yet; cache on the part if it does.

import (
	"bufio"
	"encoding/base64"
	"encoding/binary"
	"image"
	_ "image/gif"  // register the decoder for image.DecodeConfig
	_ "image/jpeg" // ditto
	_ "image/png"  // ditto
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// PartTokenHints names what decides a part's price. The zero value is valid:
// no dialect, no model, text at chars/3.
type PartTokenHints struct {
	// Dialect is the endpoint's dialect (DialectAnthropic, DialectOpenAI, …).
	// DialectAnthropic prices images as Claude, DialectOpenAI as OpenAI; any
	// other value (llama.cpp, OpenRouter, "") leaves the choice to Model, and
	// with no recognizable Model counts the most of both.
	Dialect string
	// Model is the model id as sent ("claude-opus-4-7", "gpt-4o",
	// "anthropic/claude-sonnet-5", "anthropic.claude-…-v1:0"). It picks the
	// family and, within it, the row: Claude's resolution tier, OpenAI's tile
	// or patch table. An unrecognized id within a known family takes that
	// family's most expensive row.
	Model string
	// Text estimates a string's tokens: a text part, a text file, a PDF's
	// nothing. nil is chars/3 rounded up (agent.CharsByThree, the default).
	Text func(string) int
}

func (h PartTokenHints) text(s string) int {
	if h.Text != nil {
		return h.Text(s)
	}
	if s == "" {
		return 0
	}
	return (len(s) + 2) / 3
}

// PartTokens estimates one content part's prompt tokens by its kind (see the
// file comment). It never counts a media payload's base64 as text.
func PartTokens(p ContentPart, h PartTokenHints) int {
	switch {
	case p.ImageURL != nil || p.Type == "image_url":
		detail, url := "", ""
		if p.ImageURL != nil {
			detail, url = p.ImageURL.Detail, p.ImageURL.URL
		}
		if w, ht, ok := imageURIDims(url); ok {
			return ImageTokens(w, ht, detail, h)
		}
		return unsizedImageTokens(detail, h)
	case p.InputAudio != nil:
		return audioTokens(p.InputAudio)
	case p.VideoURL != nil:
		return videoTokens(p.VideoURL.URL)
	case p.File != nil:
		return fileTokens(h, p.File)
	}
	return h.text(p.Text)
}

// ImageTokens is an image of w x h pixels under the hinted family's published
// formula. detail is OpenAI's ("low", "high", "auto", "original"; "" = auto);
// Claude has no such knob. Unknown family: the larger of Claude's
// high-resolution tier and OpenAI's newest row.
func ImageTokens(w, h int, detail string, hints PartTokenHints) int {
	if w <= 0 || h <= 0 {
		return unsizedImageTokens(detail, hints)
	}
	m := modelName(hints.Model)
	switch imageFamily(hints.Dialect, m) {
	case familyClaude:
		return claudeImageTokens(w, h, claudeHighRes(m))
	case familyOpenAI:
		return openAIImageTokens(m, detail, w, h)
	}
	return max(claudeImageTokens(w, h, true), openAIImageTokens("", detail, w, h))
}

// unsizedImageTokens prices an image the client cannot measure. Claude: the
// tier's token cap (every large image is downscaled to it). OpenAI: a 12 MP
// phone photo (4032x3024) or a 2048x768 strip, whichever the formula charges
// more for: a capped formula (tiles, a patch budget) reaches its cap on one of
// the two; the "original" rows, which have no budget, charge the photo. Larger
// images exist; most that reach a prompt are screenshots or phone photos, and
// those fit. Unknown family: the larger of the two.
func unsizedImageTokens(detail string, h PartTokenHints) int {
	m := modelName(h.Model)
	claude := func(highRes bool) int {
		if highRes {
			return 4784
		}
		return 1568
	}
	openai := func(m string) int {
		return max(openAIImageTokens(m, detail, 4032, 3024), openAIImageTokens(m, detail, 2048, 768))
	}
	switch imageFamily(h.Dialect, m) {
	case familyClaude:
		return claude(claudeHighRes(m))
	case familyOpenAI:
		return openai(m)
	}
	return max(claude(true), openai(""))
}

const (
	familyUnknown = iota
	familyClaude
	familyOpenAI
)

// modelName lowercases a model id and drops a router's "vendor/" prefix.
func modelName(model string) string {
	m := strings.ToLower(strings.TrimSpace(model))
	if i := strings.LastIndexByte(m, '/'); i >= 0 {
		m = m[i+1:]
	}
	return m
}

// openAIModel matches OpenAI's vision-capable naming: gpt-*, chatgpt-*, o1/o3/o4.
var openAIModel = regexp.MustCompile(`^(gpt-|chatgpt-|o[134]($|-))`)

func imageFamily(dialect, m string) int {
	switch {
	case strings.Contains(m, "claude"):
		return familyClaude
	case openAIModel.MatchString(m):
		return familyOpenAI
	case dialect == DialectAnthropic:
		return familyClaude
	case dialect == DialectOpenAI:
		return familyOpenAI
	}
	return familyUnknown
}

// --- Claude ---------------------------------------------------------------
//
// https://platform.claude.com/docs/en/build-with-claude/vision ("Resolution and
// token cost", read 2026-12-15): an image costs ceil(w/28) x ceil(h/28) visual
// tokens, one per 28x28 patch, after a downscale to the tier's limits. Tiers:
// high-resolution (Claude 4.7 and later) 2,576 px long edge and 4,784 tokens;
// standard (all other models) 1,568 px and 1,568 tokens. The downscale is
// https://platform.claude.com/docs/en/build-with-claude/vision-coordinates
// ("How Claude resizes and pads images"): the largest aspect-preserving size
// whose 28-padded edges fit the edge limit and whose patch count fits the token
// limit; claudeResized is that page's Go reference implementation. (The older
// guidance, (w*h)/750 after a resize to a 1,568 px edge, gives about the same
// number on the standard tier: 1568x1568 → 1092x1092 → 1,590 vs 1,521.)

func claudeImageTokens(w, h int, highRes bool) int {
	maxEdge, maxTok := 1568, 1568
	if highRes {
		maxEdge, maxTok = 2576, 4784
	}
	rw, rh := claudeResized(w, h, maxEdge, maxTok)
	return claudePatches(rw, rh)
}

func claudePatches(w, h int) int { return ((w + 27) / 28) * ((h + 27) / 28) }

func claudeResized(w, h, maxEdge, maxTok int) (int, int) {
	fits := func(w, h int) bool {
		return ((w+27)/28)*28 <= maxEdge && ((h+27)/28)*28 <= maxEdge && claudePatches(w, h) <= maxTok
	}
	if fits(w, h) {
		return w, h
	}
	if h > w {
		rh, rw := claudeResized(h, w, maxEdge, maxTok)
		return rw, rh
	}
	aspect := float64(w) / float64(h)
	lo, hi := 1, w // lo always fits; hi never does
	for lo+1 < hi {
		mid := (lo + hi) / 2
		if fits(mid, max(int(math.RoundToEven(float64(mid)/aspect)), 1)) {
			lo = mid
		} else {
			hi = mid
		}
	}
	return lo, max(int(math.RoundToEven(float64(lo)/aspect)), 1)
}

// claudeHighRes says whether a Claude model id is on the high-resolution tier:
// Claude 4.7 and later. The version is the first number after "claude" and the
// next number below 100 (a date like 20251001 is not a minor version):
// claude-opus-4-7 → 4.7, claude-haiku-4-5-20251001 → 4.5, claude-3-5-sonnet →
// 3.5, claude-opus-5 → 5. No version visible ("" too) → high: the dearer tier.
func claudeHighRes(m string) bool {
	_, rest, ok := strings.Cut(m, "claude")
	if !ok {
		return true
	}
	major, minor := -1, 0
	for _, tok := range strings.FieldsFunc(rest, func(r rune) bool { return r == '-' || r == '.' || r == '@' || r == ':' }) {
		n, err := strconv.Atoi(tok)
		if err != nil {
			continue
		}
		if major < 0 {
			major = n
			continue
		}
		if n < 100 {
			minor = n
		}
		break
	}
	if major < 0 {
		return true
	}
	return major > 4 || major == 4 && minor >= 7
}

// --- OpenAI ---------------------------------------------------------------
//
// https://developers.openai.com/api/docs/guides/images-vision ("Calculating
// costs", read 2026-12-15). Two methods:
//
//	tiles   (gpt-4o, gpt-4.1, gpt-5, gpt-5.1, o1, o3): low = base tokens; high
//	        and auto = fit in 2048x2048, shortest side down to 768, then base +
//	        tile tokens per 512 px square. Base/tile: 85/170 (gpt-4o, gpt-4.1),
//	        70/140 (gpt-5, gpt-5.1), 75/150 (o1, o3), 2833/5667 (gpt-4o-mini).
//	patches (everything newer, and the -mini/-nano lines): ceil(w/32) x
//	        ceil(h/32) patches after a fit to the detail's pixel limit and patch
//	        budget, times the model's multiplier, rounded up.
//
// Rows not in the sizing table (gpt-4.1-nano, o4-mini, gpt-5-mini, gpt-5-nano,
// all deprecated) take gpt-4.1-mini's limits with their own multiplier. An
// unrecognized id takes the newest row (gpt-6/gpt-5.6: auto = original, no
// budget below the 30,000-patch refusal): the dearest, and what a new model id
// most likely is.

type patchLimit struct{ maxDim, budget int }

type patchRow struct {
	mult                  float64
	low, high, auto, orig patchLimit
}

var (
	limits41 = patchLimit{2048, 6144}
	rowGPT41 = func(mult float64) patchRow { return patchRow{mult, limits41, limits41, limits41, limits41} }
	rowGPT54 = patchRow{1.2, limits41, patchLimit{2048, 2500}, patchLimit{2048, 2500}, patchLimit{6000, 10000}}
	rowGPT55 = patchRow{1.2, patchLimit{512, 0}, patchLimit{2048, 2500}, patchLimit{6000, 10000}, patchLimit{6000, 10000}}
	rowNewer = patchRow{1.2, patchLimit{512, 0}, patchLimit{2048, 2500}, patchLimit{65535, 30000}, patchLimit{65535, 30000}}
)

// is reports whether m is the model name or a dated/suffixed variant of it.
func is(m, name string) bool { return m == name || strings.HasPrefix(m, name+"-") }

func openAIImageTokens(m, detail string, w, h int) int {
	tile := func(base, per int) int { return openAITiles(detail, w, h, base, per) }
	switch {
	case is(m, "gpt-4o-mini"):
		return tile(2833, 5667)
	case is(m, "gpt-4.1-mini"):
		return openAIPatches(rowGPT41(1.62), detail, w, h)
	case is(m, "gpt-4.1-nano"):
		return openAIPatches(rowGPT41(2.46), detail, w, h)
	case is(m, "gpt-4o"), is(m, "chatgpt-4o"), is(m, "gpt-4.1"):
		return tile(85, 170)
	case is(m, "o4-mini"):
		return openAIPatches(rowGPT41(1.72), detail, w, h)
	case is(m, "o1"), is(m, "o3"):
		return tile(75, 150)
	case is(m, "gpt-5-mini"):
		return openAIPatches(rowGPT41(1.2), detail, w, h)
	case is(m, "gpt-5-nano"):
		return openAIPatches(rowGPT41(1.5), detail, w, h)
	case is(m, "gpt-5.1"), is(m, "gpt-5"):
		return tile(70, 140)
	case is(m, "gpt-5.2"):
		return openAIPatches(rowGPT41(1.2), detail, w, h)
	case is(m, "gpt-5.4"):
		return openAIPatches(rowGPT54, detail, w, h)
	case is(m, "gpt-5.5"):
		return openAIPatches(rowGPT55, detail, w, h)
	}
	return openAIPatches(rowNewer, detail, w, h)
}

func openAITiles(detail string, w, h, base, per int) int {
	if strings.EqualFold(detail, "low") {
		return base
	}
	fw, fh := float64(w), float64(h)
	if s := 2048 / math.Max(fw, fh); s < 1 {
		fw, fh = math.Floor(fw*s), math.Floor(fh*s)
	}
	if short := math.Min(fw, fh); short > 768 {
		s := 768 / short
		fw, fh = math.Floor(fw*s), math.Floor(fh*s)
	}
	tiles := int(math.Ceil(fw/512)) * int(math.Ceil(fh/512))
	return base + tiles*per
}

func openAIPatches(r patchRow, detail string, w, h int) int {
	lim := r.auto
	switch strings.ToLower(detail) {
	case "low":
		lim = r.low
	case "high":
		lim = r.high
	case "original":
		lim = r.orig
	}
	fw, fh := float64(w), float64(h)
	if s := float64(lim.maxDim) / math.Max(fw, fh); s < 1 {
		fw, fh = math.Floor(fw*s), math.Floor(fh*s)
	}
	patches := func(w, h float64) int { return int(math.Ceil(w/32)) * int(math.Ceil(h/32)) }
	if lim.budget > 0 && patches(fw, fh) > lim.budget {
		// The guide's shrink: scale to the budget's area, then down to whole
		// patches on the tighter axis.
		s := math.Sqrt(32 * 32 * float64(lim.budget) / (fw * fh))
		pw, ph := fw*s/32, fh*s/32
		s *= math.Min(math.Floor(pw)/pw, math.Floor(ph)/ph)
		fw, fh = math.Floor(fw*s), math.Floor(fh*s)
	}
	return int(math.Ceil(float64(patches(max(fw, 1), max(fh, 1))) * r.mult))
}

// --- image header ---------------------------------------------------------

// imageURIDims reads a base64 data: URI image's size from its header, decoding
// only the base64 the header needs.
func imageURIDims(uri string) (int, int, bool) {
	if !strings.HasPrefix(uri, "data:") {
		return 0, 0, false
	}
	meta, data, ok := strings.Cut(uri[len("data:"):], ",")
	if !ok || !strings.HasSuffix(meta, ";base64") {
		return 0, 0, false
	}
	return ImageSize(base64.NewDecoder(base64.StdEncoding, strings.NewReader(data)))
}

// ImageSize reads an image's pixel size from its header without decoding its
// pixels: png, jpeg and gif through image.DecodeConfig, webp from its first
// chunk (the stdlib has no webp decoder). ok is false for anything else.
func ImageSize(r io.Reader) (w, h int, ok bool) {
	br := bufio.NewReader(r)
	if head, _ := br.Peek(30); len(head) >= 16 && string(head[0:4]) == "RIFF" && string(head[8:12]) == "WEBP" {
		w, h := webpSize(head)
		return w, h, w > 0 && h > 0
	}
	c, _, err := image.DecodeConfig(br)
	if err != nil || c.Width <= 0 || c.Height <= 0 {
		return 0, 0, false
	}
	return c.Width, c.Height, true
}

// webpSize parses a WebP's first chunk: VP8X (extended), VP8L (lossless) or
// "VP8 " (lossy). Same parse as files' webpDims.
func webpSize(b []byte) (int, int) {
	if len(b) < 30 {
		return 0, 0
	}
	u24 := func(p []byte) int { return int(p[0]) | int(p[1])<<8 | int(p[2])<<16 }
	switch string(b[12:16]) {
	case "VP8X":
		return 1 + u24(b[24:27]), 1 + u24(b[27:30])
	case "VP8L":
		if b[20] != 0x2f {
			return 0, 0
		}
		v := binary.LittleEndian.Uint32(b[21:25])
		return 1 + int(v&0x3FFF), 1 + int((v>>14)&0x3FFF)
	case "VP8 ":
		return int(binary.LittleEndian.Uint16(b[26:28]) & 0x3FFF), int(binary.LittleEndian.Uint16(b[28:30]) & 0x3FFF)
	}
	return 0, 0
}

// --- audio, video, files --------------------------------------------------

const (
	// PDFPageTextTokens is one PDF page's text: the top of the 1,500–3,000
	// tokens per page the Claude PDF guide gives
	// (https://platform.claude.com/docs/en/build-with-claude/pdf-support).
	// Each page is also sent as an image, rasterized at a size the client does
	// not control, so a page costs PDFPageTextTokens + PDFPageImageTokens.
	PDFPageTextTokens = 3000
	// PDFPageImageTokens is one page's image: Claude's standard-tier cap
	// (1,568) rounded up. The page raster's size is not published.
	PDFPageImageTokens = 1600
	// PDFPageTokenEstimate is one PDF page: its text and its page image.
	PDFPageTokenEstimate = PDFPageTextTokens + PDFPageImageTokens
	// pdfBytesPerPage is the page count's fallback when no page object can be
	// seen (PDF 1.5 object streams compress them): one page per this many
	// bytes, at least one. A scanned page is ~100 KB–1 MB, a text page far less,
	// so a text PDF counts high here — the safe side.
	pdfBytesPerPage = 100 << 10

	// AudioTokensPerSecond is the densest audio encoder rate we know of: Gemini
	// documents 32 tokens per second; Whisper-style encoders behind Qwen2-Audio
	// and Qwen-Omni emit 25. Not measured against a llama.cpp or vLLM server.
	AudioTokensPerSecond = 32
	// audioBytesPerSecond is the duration fallback for a container whose header
	// is not read here (mp3, flac, ogg): 128 kbps. Lossless audio is several
	// times denser, so it counts long — the safe side.
	audioBytesPerSecond = 16000

	// VideoTokensPerSecond is one second of video: Gemini's documented ~258
	// tokens per second of frames plus its 32 of audio, rounded up. Frame
	// sampling on llama.cpp and vLLM is model-specific; not measured.
	VideoTokensPerSecond = 300
	// videoBytesPerSecond is the duration from size when the container's
	// header gives none: 1 Mbps, low for any camera or screen recording, so the
	// duration counts long.
	videoBytesPerSecond = 125000
	// VideoURLTokenEstimate is a video given by URL, whose size the client
	// cannot see: one minute.
	VideoURLTokenEstimate = 60 * VideoTokensPerSecond
)

// audioTokens: duration from a WAV header or an mp4/m4a mvhd box when there is
// one, else from size at audioBytesPerSecond.
func audioTokens(a *InputAudio) int {
	raw, err := base64.StdEncoding.DecodeString(a.Data)
	if err != nil || len(raw) == 0 {
		return AudioTokensPerSecond // at least a second: the part is not free
	}
	secs := float64(len(raw)) / audioBytesPerSecond
	if s, ok := wavSeconds(raw); ok {
		secs = s
	} else if s, ok := mp4Seconds(raw); ok {
		secs = s
	}
	return max(1, int(math.Ceil(secs*AudioTokensPerSecond)))
}

// wavSeconds reads a RIFF/WAVE header: the data chunk's size over the fmt
// chunk's byte rate.
func wavSeconds(b []byte) (float64, bool) {
	if len(b) < 12 || string(b[0:4]) != "RIFF" || string(b[8:12]) != "WAVE" {
		return 0, false
	}
	var byteRate, dataLen uint32
	for off := 12; off+8 <= len(b); {
		id, n := string(b[off:off+4]), binary.LittleEndian.Uint32(b[off+4:off+8])
		body := off + 8
		switch id {
		case "fmt ":
			if body+12 <= len(b) {
				byteRate = binary.LittleEndian.Uint32(b[body+8 : body+12])
			}
		case "data":
			// A streamed WAV says 0xFFFFFFFF here; the bytes present are the
			// length that is real.
			dataLen = n
			if avail := int64(len(b) - body); int64(n) > avail {
				dataLen = uint32(avail)
			}
		}
		if byteRate > 0 && dataLen > 0 {
			return float64(dataLen) / float64(byteRate), true
		}
		next := body + int(n) + int(n&1) // chunks are word-aligned
		if next <= off {
			break
		}
		off = next
	}
	return 0, false
}

// mp4Seconds reads an ISO base media file's (mp4, mov, m4a) duration from
// moov/mvhd: duration over timescale. A file whose moov sits after a large
// mdat is still found (top-level boxes are walked by size, not scanned).
func mp4Seconds(b []byte) (float64, bool) {
	moov, ok := mp4Box(b, "moov")
	if !ok {
		return 0, false
	}
	mvhd, ok := mp4Box(moov, "mvhd")
	if !ok || len(mvhd) < 20 {
		return 0, false
	}
	var scale uint32
	var dur uint64
	if mvhd[0] == 1 { // version 1: 64-bit times
		if len(mvhd) < 32 {
			return 0, false
		}
		scale, dur = binary.BigEndian.Uint32(mvhd[20:24]), binary.BigEndian.Uint64(mvhd[24:32])
	} else {
		scale, dur = binary.BigEndian.Uint32(mvhd[12:16]), uint64(binary.BigEndian.Uint32(mvhd[16:20]))
	}
	if scale == 0 || dur == 0 || dur == math.MaxUint32 || dur == math.MaxUint64 {
		return 0, false
	}
	return float64(dur) / float64(scale), true
}

// mp4Box finds a box among b's direct children and returns its payload.
func mp4Box(b []byte, typ string) ([]byte, bool) {
	for off := 0; off+8 <= len(b); {
		size := uint64(binary.BigEndian.Uint32(b[off : off+4]))
		hdr := uint64(8)
		switch size {
		case 0: // to the end
			size = uint64(len(b) - off)
		case 1: // 64-bit size follows the type
			if off+16 > len(b) {
				return nil, false
			}
			size, hdr = binary.BigEndian.Uint64(b[off+8:off+16]), 16
		}
		if size < hdr {
			return nil, false
		}
		if string(b[off+4:off+8]) == typ {
			end := min(uint64(len(b)), uint64(off)+size)
			return b[uint64(off)+hdr : end], true
		}
		if size > uint64(len(b)-off) {
			return nil, false
		}
		off += int(size)
	}
	return nil, false
}

// videoTokens: duration from the mvhd box of a data: URI, else from its size
// at videoBytesPerSecond; a URL is VideoURLTokenEstimate.
func videoTokens(url string) int {
	raw, ok := dataURIBytes(url)
	if !ok {
		return VideoURLTokenEstimate
	}
	if s, ok := mp4Seconds(raw); ok {
		return max(VideoTokensPerSecond, int(math.Ceil(s*VideoTokensPerSecond)))
	}
	return max(VideoTokensPerSecond, len(raw)*VideoTokensPerSecond/videoBytesPerSecond)
}

// fileTokens: a PDF by its pages, text by its text, anything else (or a file
// by id) as one PDF page.
func fileTokens(h PartTokenHints, f *FileRef) int {
	raw, ok := dataURIBytes(f.FileData)
	if !ok {
		return PDFPageTokenEstimate
	}
	media, _, _ := strings.Cut(strings.TrimPrefix(f.FileData, "data:"), ";")
	switch media = strings.ToLower(media); {
	case media == "application/pdf":
		return pdfPages(raw) * PDFPageTokenEstimate
	case strings.HasPrefix(media, "text/"), media == "application/json", media == "application/xml":
		return h.text(string(raw))
	}
	return PDFPageTokenEstimate
}

// pdfPageObject matches a page object's type and not the page tree's
// ("/Type /Pages": \b fails between "e" and "s").
var pdfPageObject = regexp.MustCompile(`/Type\s*/Page\b`)

// pdfPages counts page objects; none visible (object streams) falls back to
// size.
func pdfPages(raw []byte) int {
	if n := len(pdfPageObject.FindAllIndex(raw, -1)); n > 0 {
		return n
	}
	return max(1, len(raw)/pdfBytesPerPage)
}
