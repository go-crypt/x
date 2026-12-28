// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: BSD-3-Clause

// Package base64 implements the variants of base64 which password hashes use.
//
// [EncodeCrypt] is the encoding of crypt(3), which takes the bits of the input in another order than RFC 4648 does. The
// others only have another alphabet than the encoding of RFC 4648: [BcryptEncoding] is that of bcrypt, and
// [AdaptedEncoding] has a "." in place of the "+".
package base64
