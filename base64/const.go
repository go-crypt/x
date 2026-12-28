// SPDX-FileCopyrightText: 2022 The go-crypt Authors
//
// SPDX-License-Identifier: BSD-3-Clause

package base64

import (
	"encoding/base64"
)

const (
	cryptB64Alphabet  = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	bcryptB64Alphabet = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	encodeAdapted     = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789./"
)

var (
	// AdaptedEncoding is the standard base64 encoding with a "." in place of the "+".
	AdaptedEncoding = base64.NewEncoding(encodeAdapted)

	// BcryptEncoding is the Bcrypt Base64 Alternative encoding.
	BcryptEncoding = base64.NewEncoding(bcryptB64Alphabet)
)
