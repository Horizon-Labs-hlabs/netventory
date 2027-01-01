package irisexport

import (
	"regexp"
	"strings"
	"unicode"
)

// clean makes a value from a data source safe for a single-line field: no
// control or invisible characters (they can hide or reorder text), no angle
// brackets (HTML), one line, at most n characters.
func clean(s string, n int) string {
	s = strings.ToValidUTF8(s, "")
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '<':
			return '‹'
		case r == '>':
			return '›'
		case unicode.IsSpace(r):
			return ' '
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r):
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > n {
		s = strings.TrimSpace(string(r[:n-1])) + "…"
	}
	return s
}

// mdBreaker takes the meaning from Markdown links, images and code, and
// keeps foreign addresses from becoming clickable, in case a text is
// rendered later (notes, reports).
var mdBreaker = strings.NewReplacer("](", "] (", "][", "] [", "]:", "] :", "`", "'", "://", "[:]//")

// cleanText is clean for free text (titles, models, reasons).
func cleanText(s string, n int) string { return clean(mdBreaker.Replace(s), n) }

// cleanTag also removes the separator IRIS uses.
func cleanTag(s string) string { return clean(strings.ReplaceAll(s, ",", " "), 100) }

// The description of an IRIS entry belongs to the analysts; Netventory only
// owns the lines between these two markers.
const (
	blockStart = "--- Netventory (updated automatically, write outside of these lines) ---"
	blockEnd   = "--- End of Netventory ---"
)

var blockID = regexp.MustCompile(`(?m)^Netventory ID: ([0-9a-f-]{36})$`)

// The markers only count as whole lines: texts from sources are always one
// line behind a label, so they can neither end the block nor name an asset.
var (
	startLine = regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(blockStart) + `$`)
	endLine   = regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(blockEnd) + `$`)
)

func splitBlock(desc string) (before, block, after string, ok bool) {
	i := startLine.FindStringIndex(desc)
	if i == nil {
		return desc, "", "", false
	}
	j := endLine.FindStringIndex(desc[i[0]:])
	if j == nil {
		return desc, "", "", false
	}
	end := i[0] + j[1]
	return desc[:i[0]], desc[i[0]:end], desc[end:], true
}

// blockAsset returns the asset ID a Netventory block names, "" without one.
func blockAsset(desc string) string {
	_, block, _, ok := splitBlock(unixLines(desc))
	if !ok {
		return ""
	}
	if m := blockID.FindStringSubmatch(block); m != nil {
		return m[1]
	}
	return ""
}

func unixLines(s string) string { return strings.ReplaceAll(s, "\r\n", "\n") }

// mergeDescription puts block into the current description. sent says that
// a block was written before: if it is gone now, somebody removed it.
func mergeDescription(current, block string, sent bool) (string, bool) {
	current = unixLines(current)
	before, _, after, ok := splitBlock(current)
	var next string
	switch {
	case ok:
		next = before + block + after
	case strings.TrimSpace(current) == "":
		next = block
	case sent:
		return current, false
	default:
		next = strings.TrimRight(current, "\n ") + "\n\n" + block
	}
	return next, next != current
}
