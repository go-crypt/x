// SPDX-FileCopyrightText: 2024 Solar Designer. All rights reserved.
// SPDX-FileCopyrightText: 2025 The go-crypt Authors
//
// SPDX-License-Identifier: BSD-3-Clause

package yescrypt

import (
	"errors"
)

const (
	// maxSettingLN is the maximum base 2 logarithm of N in an encoded setting.
	maxSettingLN = 63

	// maxSettingR is the maximum r in an encoded setting.
	maxSettingR = 1<<30 - 1
)

var errBadSetting = errors.New("yescrypt: bad setting")

const itoa64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

var atoi64Partial = [...]byte{
	0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
	64, 64, 64, 64, 64, 64, 64,
	12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
	25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37,
	64, 64, 64, 64, 64, 64,
	38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50,
	51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63,
}

func atoi64(c byte) int {
	if c >= '.' && c <= 'z' {
		return int(atoi64Partial[c-'.'])
	}

	return 64
}

// Encode64 encodes src with the base64 encoding of crypt(3).
func Encode64(src []byte) []byte {
	dst := make([]byte, 0, (len(src)*8+5)/6)

	for i := 0; i < len(src); {
		value, bits := uint32(0), 0

		for ; bits < 24 && i < len(src); bits += 8 {
			value |= uint32(src[i]) << bits
			i++
		}

		for ; bits > 0; bits -= 6 {
			dst = append(dst, itoa64[value&0x3f])
			value >>= 6
		}
	}

	return dst
}

// Decode64 decodes src from the base64 encoding of crypt(3). It returns nil if src is not valid.
func Decode64(src []byte) []byte {
	dst := make([]byte, 0, len(src)*3/4)

	for i := 0; i < len(src); {
		value, bits := uint32(0), uint32(0)

		for ; bits < 24 && i < len(src); bits += 6 {
			c := atoi64(src[i])
			if c > 63 {
				return nil
			}

			i++
			value |= uint32(c) << bits
		}

		if bits < 12 { // Must have at least one full byte.
			return nil
		}

		for ; bits >= 8; bits -= 8 {
			dst = append(dst, byte(value))
			value >>= 8
		}

		if value != 0 { // May have 2 or 4 bits left, which must be 0.
			return nil
		}
	}

	return dst
}

// appendUint32 appends the variable-length encoding of src to dst. Values up to 47 more than min are encoded as a single
// character. It returns nil if src can't be encoded.
func appendUint32(dst []byte, src, min uint32) []byte {
	if src < min {
		return nil
	}

	src -= min

	start, end, bits := uint32(0), uint32(47), uint32(0)

	for {
		count := (end + 1 - start) << bits
		if src < count {
			break
		}

		if start >= 63 {
			return nil
		}

		start = end + 1
		end = start + (62-end)/2
		src -= count
		bits += 6
	}

	dst = append(dst, itoa64[start+(src>>bits)])

	for bits > 0 {
		bits -= 6
		dst = append(dst, itoa64[(src>>bits)&0x3f])
	}

	return dst
}

// decodeUint32 decodes a value encoded by appendUint32 from the start of src, and returns it with the remainder of src.
func decodeUint32(src []byte, min uint32) (value uint32, remainder []byte, ok bool) {
	if len(src) == 0 {
		return 0, nil, false
	}

	c := uint32(atoi64(src[0]))
	if c > 63 {
		return 0, nil, false
	}

	src = src[1:]

	start, end, bits := uint32(0), uint32(47), uint32(0)

	value = min

	for c > end {
		value += (end + 1 - start) << bits
		start = end + 1
		end = start + (62-end)/2
		bits += 6
	}

	value += (c - start) << bits

	for bits > 0 {
		if len(src) == 0 {
			return 0, nil, false
		}

		if c = uint32(atoi64(src[0])); c > 63 {
			return 0, nil, false
		}

		src = src[1:]
		bits -= 6
		value += c << bits
	}

	return value, src, true
}

// EncodeSetting encodes the yescrypt parameters, where ln is the base 2 logarithm of N. It returns nil if ln is not
// between 1 and 63, or r is not between 1 and 1<<30 - 1. The flags are currently ignored and the defaults are used.
func EncodeSetting(flags, ln, r int) []byte {
	if ln < 1 || ln > maxSettingLN || r < 1 || r > maxSettingR {
		return nil
	}

	// TODO: Properly handle flags instead of hardcoding 'j'.
	return appendUint32(appendUint32([]byte("j"), uint32(ln), 1), uint32(r), 1)
}

// DecodeSetting decodes the yescrypt parameters encoded by EncodeSetting, where ln is the base 2 logarithm of N. Only the
// default flags are currently supported, and settings which include the optional p, t, g, or NROM parameters are not.
// Use DecodeSettingLegacy if settings encoded by previous versions with an ln or r between 49 and 64 must be supported.
func DecodeSetting(setting []byte) (flags, ln, r int, err error) {
	// TODO: Properly handle flags.
	if len(setting) == 0 || setting[0] != 'j' {
		return 0, 0, 0, errBadSetting
	}

	uln, remainder, ok := decodeUint32(setting[1:], 1)
	if !ok || uln > maxSettingLN {
		return 0, 0, 0, errBadSetting
	}

	ur, remainder, ok := decodeUint32(remainder, 1)
	if !ok || ur > maxSettingR || len(remainder) != 0 {
		return 0, 0, 0, errBadSetting
	}

	// TODO: Properly handle flags.
	return 182, int(uln), int(ur), nil
}

// DecodeSettingLegacy is the same as DecodeSetting except it also decodes the non-standard format which previous versions
// of EncodeSetting used for an ln or r between 49 and 64. This format always encoded each of them as a single character,
// which is never valid in the standard format for these values, so all standard settings are decoded the same way as
// DecodeSetting.
func DecodeSettingLegacy(setting []byte) (flags, ln, r int, err error) {
	if flags, ln, r, err = DecodeSetting(setting); err == nil {
		return flags, ln, r, nil
	}

	if len(setting) != 3 || setting[0] != 'j' {
		return 0, 0, 0, errBadSetting
	}

	cln, cr := atoi64(setting[1]), atoi64(setting[2])
	if cln >= maxSettingLN || cr > 63 {
		return 0, 0, 0, errBadSetting
	}

	return 182, cln + 1, cr + 1, nil
}
