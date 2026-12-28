// SPDX-FileCopyrightText: 2025 The go-crypt Authors
//
// SPDX-License-Identifier: BSD-3-Clause

package yescrypt

import (
	"bytes"
	"math/bits"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDecodeSetting(t *testing.T) {
	testCases := []struct {
		name string
		have []byte
		flag int
		ln   int
		r    int
		err  string
	}{
		{
			"ShouldDecodeDefault",
			[]byte("j9T"),
			182,
			12,
			32,
			"",
		},
		{"ShouldDecodeMinimum", []byte("j.."), 182, 1, 1, ""},
		{"ShouldDecodeSingleCharacterMaximum", []byte("jjj"), 182, 48, 48, ""},
		{"ShouldDecodeMultiCharacterBlockSize", []byte("j9kE"), 182, 12, 65, ""},
		{"ShouldDecodeMultiCharacterIterations", []byte("jkB5"), 182, 62, 8, ""},
		{"ShouldErrorEmpty", []byte(""), 0, 0, 0, "yescrypt: bad setting"},
		{"ShouldErrorUnsupportedFlags", []byte("k9T"), 0, 0, 0, "yescrypt: bad setting"},
		{"ShouldErrorInvalidIterationsCharacter", []byte("j!T"), 0, 0, 0, "yescrypt: bad setting"},
		{"ShouldErrorInvalidBlockSizeCharacter", []byte("j9!"), 0, 0, 0, "yescrypt: bad setting"},
		{"ShouldErrorInvalidContinuationCharacter", []byte("j9k!"), 0, 0, 0, "yescrypt: bad setting"},
		{"ShouldErrorMissingBlockSize", []byte("j9"), 0, 0, 0, "yescrypt: bad setting"},
		{"ShouldErrorTruncatedBlockSize", []byte("j9k"), 0, 0, 0, "yescrypt: bad setting"},
		{"ShouldErrorTrailingCharacters", []byte("j9T."), 0, 0, 0, "yescrypt: bad setting"},
		{"ShouldErrorIterationsTooLarge", []byte("jkD5"), 0, 0, 0, "yescrypt: bad setting"},
		{"ShouldErrorBlockSizeTooLarge", []byte("j9zzzzzz"), 0, 0, 0, "yescrypt: bad setting"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			flag, ln, r, err := DecodeSetting(tc.have)

			if tc.err == "" {
				assert.Equal(t, tc.flag, flag)
				assert.Equal(t, tc.ln, ln)
				assert.Equal(t, tc.r, r)
				assert.NoError(t, err)
			} else {
				assert.EqualError(t, err, tc.err)
			}

		})
	}
}

func TestEncodeSetting(t *testing.T) {
	testCases := []struct {
		name     string
		flag     int
		ln       int
		r        int
		expected []byte
	}{
		{
			"ShouldEncodeDefault",
			182,
			12,
			32,
			[]byte("j9T"),
		},
		// The multi-character values are generated with the yescrypt reference implementation.
		{"ShouldEncodeMinimum", 182, 1, 1, []byte("j..")},
		{"ShouldEncodeSingleCharacterMaximum", 182, 48, 48, []byte("jjj")},
		{"ShouldEncodeMultiCharacterBlockSize49", 182, 12, 49, []byte("j9k.")},
		{"ShouldEncodeMultiCharacterBlockSize64", 182, 12, 64, []byte("j9kD")},
		{"ShouldEncodeMultiCharacterBlockSize65", 182, 12, 65, []byte("j9kE")},
		{"ShouldEncodeMultiCharacterBlockSize96", 182, 12, 96, []byte("j9kj")},
		{"ShouldEncodeMultiCharacterIterations", 182, 62, 8, []byte("jkB5")},
		{"ShouldNotEncodeIterationsTooSmall", 182, 0, 8, nil},
		{"ShouldNotEncodeIterationsTooLarge", 182, 64, 8, nil},
		{"ShouldNotEncodeBlockSizeTooSmall", 182, 12, 0, nil},
		{"ShouldNotEncodeBlockSizeNegative", 182, 12, -1, nil},
		{"ShouldNotEncodeBlockSizeTooLarge", 182, 12, 1 << 30, nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual := EncodeSetting(tc.flag, tc.ln, tc.r)

			assert.Equal(t, tc.expected, actual)
		})
	}
}

func TestSettingRoundTrip(t *testing.T) {
	for ln := 1; ln <= 63; ln++ {
		for _, r := range []int{1, 8, 32, 48, 49, 560, 561, 16944, 16945, 1<<20 + 1, 1<<30 - 1} {
			_, actualLN, actualR, err := DecodeSetting(EncodeSetting(182, ln, r))

			assert.NoError(t, err)
			assert.Equal(t, ln, actualLN)
			assert.Equal(t, r, actualR)
		}
	}
}

func TestHashSaltLength(t *testing.T) {
	for _, length := range []int{64, 65} {
		setting := append([]byte("$y$j7.$"), Encode64(bytes.Repeat([]byte{1}, length))...)

		hash, err := Hash([]byte("password"), setting)

		if length <= 64 {
			assert.NoError(t, err)
			assert.NotNil(t, hash)
		} else {
			assert.EqualError(t, err, "yescrypt: salt is too long")
			assert.Nil(t, hash)
		}
	}
}

func TestKeyInvalidParameters(t *testing.T) {
	// The largest N which passes the overflow checks can be allocated on 32-bit platforms.
	large := maxInt/256 + 1
	if bits.UintSize == 32 {
		large = maxInt/2 + 1
	}

	testCases := []struct {
		name      string
		n, r, len int
		err       string
	}{
		{"ShouldErrorNegativeKeyLength", 4, 1, -1, "yescrypt: keyLen must be >= 0"},
		{"ShouldErrorMemoryTooLarge", large, 1, 32, "yescrypt: parameters are too large"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.NotPanics(t, func() {
				key, err := Key([]byte("password"), []byte("salt"), tc.n, tc.r, 1, tc.len)

				assert.Nil(t, key)
				assert.EqualError(t, err, tc.err)
			})
		})
	}
}

func TestDecodeSettingLegacy(t *testing.T) {
	testCases := []struct {
		name   string
		have   []byte
		ln     int
		r      int
		strict bool
		err    string
	}{
		{"ShouldDecodeDefault", []byte("j9T"), 12, 32, true, ""},
		{"ShouldDecodeSingleCharacterMaximum", []byte("jjj"), 48, 48, true, ""},
		{"ShouldDecodeStandardMultiCharacterBlockSize", []byte("j9k."), 12, 49, true, ""},
		{"ShouldDecodeStandardMultiCharacterIterations", []byte("jkB5"), 62, 8, true, ""},
		{"ShouldDecodeLegacyBlockSizeMinimum", []byte("j9k"), 12, 49, false, ""},
		{"ShouldDecodeLegacyBlockSizeMaximum", []byte("j9z"), 12, 64, false, ""},
		{"ShouldDecodeLegacyIterationsMinimum", []byte("jk5"), 49, 8, false, ""},
		{"ShouldDecodeLegacyIterationsMaximum", []byte("jy5"), 63, 8, false, ""},
		{"ShouldDecodeLegacyIterationsAndBlockSize", []byte("jkk"), 49, 49, false, ""},
		{"ShouldErrorLegacyIterationsTooLarge", []byte("jz5"), 0, 0, false, "yescrypt: bad setting"},
		{"ShouldErrorEmpty", []byte(""), 0, 0, false, "yescrypt: bad setting"},
		{"ShouldErrorUnsupportedFlags", []byte("k9k"), 0, 0, false, "yescrypt: bad setting"},
		{"ShouldErrorInvalidIterationsCharacter", []byte("j!k"), 0, 0, false, "yescrypt: bad setting"},
		{"ShouldErrorInvalidBlockSizeCharacter", []byte("j9!"), 0, 0, false, "yescrypt: bad setting"},
		{"ShouldErrorMissingBlockSize", []byte("jk"), 0, 0, false, "yescrypt: bad setting"},
		{"ShouldErrorTrailingCharacters", []byte("j9T."), 0, 0, false, "yescrypt: bad setting"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			flags, ln, r, err := DecodeSettingLegacy(tc.have)

			assert.Equal(t, tc.ln, ln)
			assert.Equal(t, tc.r, r)

			if tc.err == "" {
				assert.NoError(t, err)
				assert.Equal(t, 182, flags)
			} else {
				assert.EqualError(t, err, tc.err)
			}

			_, _, _, err = DecodeSetting(tc.have)

			if tc.strict {
				assert.NoError(t, err)
			} else {
				assert.EqualError(t, err, "yescrypt: bad setting")
			}
		})
	}
}

// TestDecodeSettingLegacyAmbiguity checks every three character setting either has the same meaning in both formats, or is
// only valid in the legacy format.
func TestDecodeSettingLegacyAmbiguity(t *testing.T) {
	for ln := 1; ln <= 63; ln++ {
		for r := 1; r <= 64; r++ {
			setting := []byte{'j', itoa64[ln-1], itoa64[r-1]}

			_, actualLN, actualR, err := DecodeSettingLegacy(setting)

			assert.NoError(t, err)
			assert.Equal(t, ln, actualLN)
			assert.Equal(t, r, actualR)

			_, actualLN, actualR, err = DecodeSetting(setting)

			if ln <= 48 && r <= 48 {
				assert.NoError(t, err)
				assert.Equal(t, ln, actualLN)
				assert.Equal(t, r, actualR)
			} else {
				assert.Error(t, err)
			}
		}
	}
}
