// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: BSD-3-Clause

// Package crypt implements the hash functions of crypt(3) which are built from the MD5 and SHA digests: SHA-crypt with
// SHA-256 and SHA-512, sha1crypt, md5crypt, and the MD5 based function of Solaris.
//
// Each function returns only the encoded key, which is the last part of a hash such as "$6$salt$key". The rest of the
// hash is left to the caller, such as the module github.com/go-crypt/crypt.
//
// SHA-crypt is specified in [Unix crypt using SHA-256 and SHA-512]. The functions which use MD5 or SHA-1 are only for
// checking the hashes which a system already has. Do not make new hashes with them.
//
// [Unix crypt using SHA-256 and SHA-512]: https://www.akkadia.org/drepper/SHA-crypt.txt
package crypt
