package akv1

import (
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// Passwords are pinned to the code points assigned in Unicode 15.0 (spec §11,
// "Passwords"). NFC is stable for assigned code points across Unicode
// versions, so a password made only of them normalizes to the same bytes in
// every implementation whose tables are at least 15.0. golang.org/x/text picks
// its tables by Go toolchain (15.0 below go1.27, 17.0 from go1.27), and
// JavaScript runtimes use their ICU version; a code point unassigned in 15.0
// may gain a combining class or decomposition later and normalize differently.

// unicode15Assigned holds the decoded [start, end] ranges of the generated table.
var unicode15Assigned = func() [][2]rune {
	pairs := strings.Split(unicode15AssignedRanges, ",")
	out := make([][2]rune, len(pairs))
	prevEnd := int64(-1)
	total := int64(0)
	for i, pair := range pairs {
		gapHex, spanHex, ok := strings.Cut(pair, "+")
		gap, err1 := strconv.ParseInt(gapHex, 16, 32)
		span, err2 := strconv.ParseInt(spanHex, 16, 32)
		if !ok || err1 != nil || err2 != nil {
			panic("akv1: unicode table is corrupt")
		}
		start := prevEnd + 1 + gap
		end := start + span
		out[i] = [2]rune{rune(start), rune(end)}
		total += span + 1
		prevEnd = end
	}
	if total != unicode15AssignedCount || prevEnd > utf8.MaxRune {
		panic("akv1: unicode table is corrupt")
	}
	return out
}()

// IsAssignedUnicode15 reports whether r is assigned (General_Category not Cn)
// in Unicode 15.0.
func IsAssignedUnicode15(r rune) bool {
	i := sort.Search(len(unicode15Assigned), func(i int) bool { return unicode15Assigned[i][1] >= r })
	return i < len(unicode15Assigned) && unicode15Assigned[i][0] <= r
}

// Unicode15AssignedCount returns the number of code points assigned in
// Unicode 15.0 according to the table (for cross-implementation checks).
func Unicode15AssignedCount() int64 {
	var n int64
	for _, r := range unicode15Assigned {
		n += int64(r[1]-r[0]) + 1
	}
	return n
}

// normalizesUnicode15 reports whether the linked NFC tables are 15.0 or later:
// U+1E08F (Unicode 15.0, combining class 230) after U+0316 (220) reorders
// under NFC only with 15.0 or later tables.
func normalizesUnicode15() bool {
	return norm.NFC.String("a\U0001E08F\u0316") == "a\u0316\U0001E08F"
}

// CheckPortablePassword refuses a password (or backup passphrase) the user is
// choosing that would not normalize identically in every implementation: one
// that is not valid UTF-8 or holds a code point unassigned in Unicode 15.0, or
// any password when the linked normalization tables predate 15.0
// (bad_request).
//
// Call it when the user chooses a new password: a vault's first password, a
// password change, a new backup passphrase. WrapWithPassword,
// SealRecoveryBundle, SealKitBackup and the opening functions do not call it,
// so a client that re-seals with the password it just opened with (a recovery
// bundle reseal after a rekey, a parameter-upgrade re-wrap, a kit reseal) keeps
// working for a password chosen before this check existed (spec §11,
// "Passwords").
func CheckPortablePassword(password, what string) error {
	if !utf8.ValidString(password) {
		return badRequest("%s must be valid UTF-8", what)
	}
	for _, r := range password {
		if !IsAssignedUnicode15(r) {
			return badRequest("%s contains a character not assigned in Unicode 15.0; choose another", what)
		}
	}
	if !normalizesUnicode15() {
		return badRequest("this build normalizes Unicode older than 15.0; set the password on an updated client")
	}
	return nil
}
