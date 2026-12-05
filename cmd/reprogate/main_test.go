package main

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// F-02: the 200-byte title cut split a multibyte rune.
func TestFirstHeadingKeepsValidUTF8(t *testing.T) {
	for _, h := range []string{strings.Repeat("A", 199) + "é", strings.Repeat("ğ", 150), strings.Repeat("✓", 90) + "x"} {
		got := firstHeading("# " + h + "\nbody")
		if !utf8.ValidString(got) {
			t.Fatalf("firstHeading(%q...) = invalid UTF-8 %q", h[:10], got)
		}
		if len(got) > 200 {
			t.Fatalf("title longer than 200 bytes: %d", len(got))
		}
	}
}
