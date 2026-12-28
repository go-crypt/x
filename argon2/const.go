// SPDX-FileCopyrightText: 2017 The Go Authors. All rights reserved.
// SPDX-FileCopyrightText: 2022 The go-crypt Authors
//
// SPDX-License-Identifier: BSD-3-Clause

package argon2

const (
	blockLength = 128
	syncPoints  = 4
)

// Version is the Argon2 version implemented by this package.
const Version = 0x13

const (
	argon2d = iota
	argon2i
	argon2id
)
