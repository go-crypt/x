// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: BSD-3-Clause

// Package yescrypt implements Solar Designer's yescrypt, a password hashing function which is based on scrypt.
//
// [Key] derives a key, and [Hash] makes or checks a hash in the format of crypt(3), such as "$y$j9T$salt$key". Only the
// default flags of the reference implementation are supported, with p=1, t=0 and no ROM.
//
// It is a fork of [github.com/openwall/yescrypt-go]. See [yescrypt] for the design and the reference implementation.
//
// [github.com/openwall/yescrypt-go]: https://github.com/openwall/yescrypt-go
// [yescrypt]: https://www.openwall.com/yescrypt/
package yescrypt
