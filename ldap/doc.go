// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: BSD-3-Clause

// Package ldap implements the salted and unsalted digests which an LDAP directory keeps in the userPassword attribute, as
// defined by [RFC 2307 Section 5.3] and extended with a salt by common directory servers.
//
// These are a single round of a hash function, which is fast to guess. They are only for checking the hashes which a
// directory already has. Do not make new hashes with them.
//
// [RFC 2307 Section 5.3]: https://datatracker.ietf.org/doc/html/rfc2307#section-5.3
package ldap
