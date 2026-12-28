<!--
SPDX-FileCopyrightText: 2022 The go-crypt Authors

SPDX-License-Identifier: BSD-3-Clause
-->

# Cryptographic Primitives for go-crypt (go-crypt/x)

<p align="center">
  <a href="https://pkg.go.dev/github.com/go-crypt/x"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/go-reference-blue.svg?logo=go&logoColor=%2300add8&mode=dark&size=sm&variant=outline"><img alt="Go Reference" src="https://shieldcn.dev/badge/go-reference-blue.svg?logo=go&logoColor=%2300add8&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://github.com/go-crypt/x/actions/workflows/go.yml"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Factions%2Fworkflow%2Fstatus%2Fgo-crypt%2Fx%2Fgo.yml.json%3Fbranch%3Dmaster&query=%24.message&label=build&logo=githubactions&logoColor=%232088ff&mode=dark&size=sm&variant=outline"><img alt="Build" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Factions%2Fworkflow%2Fstatus%2Fgo-crypt%2Fx%2Fgo.yml.json%3Fbranch%3Dmaster&query=%24.message&label=build&logo=githubactions&logoColor=%232088ff&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://github.com/go-crypt/x/tags"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Fv%2Ftag%2Fgo-crypt%2Fx.json%3Fsort%3Dsemver&query=%24.message&label=tag&logo=github&logoColor=%23181717&mode=dark&size=sm&variant=outline"><img alt="GitHub Tag" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Fv%2Ftag%2Fgo-crypt%2Fx.json%3Fsort%3Dsemver&query=%24.message&label=tag&logo=github&logoColor=%23181717&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://github.com/go-crypt/x/blob/master/go.mod"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Fgo-mod%2Fgo-version%2Fgo-crypt%2Fx.json&query=%24.message&label=go&logo=go&logoColor=%2300add8&mode=dark&size=sm&variant=outline"><img alt="Go Version" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Fgo-mod%2Fgo-version%2Fgo-crypt%2Fx.json&query=%24.message&label=go&logo=go&logoColor=%2300add8&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://codecov.io/gh/go-crypt/x"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fcodecov%2Fc%2Fgithub%2Fgo-crypt%2Fx.json&query=%24.message&label=coverage&logo=codecov&logoColor=%23f01f7a&mode=dark&size=sm&variant=outline"><img alt="Codecov" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fcodecov%2Fc%2Fgithub%2Fgo-crypt%2Fx.json&query=%24.message&label=coverage&logo=codecov&logoColor=%23f01f7a&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/go-crypt/x"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fossf-scorecard%2Fgithub.com%2Fgo-crypt%2Fx.json&query=%24.message&label=openssf%20scorecard&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyMzAgMjMwIiBmaWxsLXJ1bGU9ImV2ZW5vZGQiPjxwYXRoIGQ9Ik0xMTgsMiAxMzIsMiAxNDUsNyAxNTYsMTcgMTYzLDM0IDE2MSw1MiAxNDUsNzcgMTM0LDEwNCAxMjksMTIzIDEzNCwxMjUgMTQ2LDEzOSAxNTksMTQxIDE2MywxMzYgMTY2LDEzNiAxODEsMTQ4IDE5NCwxNTMgMjEyLDE1MyAyMTYsMTUxIDIyMSwxNTMgMjI3LDE4NyAyMjUsMjI5IDI3LDIyOSAyNywyMjQgMzUsMjE2IDI0LDE5NCAyNCwxODUgMjcsMTc5IDU0LDE1MCA3MCwxMzkgODMsMTM0IDg2LDEyNSA5OCwxMTggMTAyLDEwNyAxMjAsNzggMTEyLDc1IDg2LDgyIDYxLDgyIDU2LDc4IDU2LDc1IDYzLDY2IDg4LDQ0IDg4LDMxIDk1LDE2IDEwNSw3IDExOCwyWiIvPjwvc3ZnPg%3D%3D&logoColor=%230f3b63&mode=dark&size=sm&variant=outline"><img alt="OpenSSF Scorecard" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fossf-scorecard%2Fgithub.com%2Fgo-crypt%2Fx.json&query=%24.message&label=openssf%20scorecard&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyMzAgMjMwIiBmaWxsLXJ1bGU9ImV2ZW5vZGQiPjxwYXRoIGQ9Ik0xMTgsMiAxMzIsMiAxNDUsNyAxNTYsMTcgMTYzLDM0IDE2MSw1MiAxNDUsNzcgMTM0LDEwNCAxMjksMTIzIDEzNCwxMjUgMTQ2LDEzOSAxNTksMTQxIDE2MywxMzYgMTY2LDEzNiAxODEsMTQ4IDE5NCwxNTMgMjEyLDE1MyAyMTYsMTUxIDIyMSwxNTMgMjI3LDE4NyAyMjUsMjI5IDI3LDIyOSAyNywyMjQgMzUsMjE2IDI0LDE5NCAyNCwxODUgMjcsMTc5IDU0LDE1MCA3MCwxMzkgODMsMTM0IDg2LDEyNSA5OCwxMTggMTAyLDEwNyAxMjAsNzggMTEyLDc1IDg2LDgyIDYxLDgyIDU2LDc4IDU2LDc1IDYzLDY2IDg4LDQ0IDg4LDMxIDk1LDE2IDEwNSw3IDExOCwyWiIvPjwvc3ZnPg%3D%3D&logoColor=%230f3b63&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://opensource.org/license/bsd-3-clause"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/github/go-crypt/x/license.svg?logo=opensourceinitiative&logoColor=%233da639&mode=dark&size=sm&variant=outline"><img alt="License" src="https://shieldcn.dev/github/go-crypt/x/license.svg?logo=opensourceinitiative&logoColor=%233da639&mode=light&size=sm&variant=outline"></picture></a>
</p>

<p align="center">
  <img src=".github/assets/gopher.svg" alt="A Go gopher in front of a shield, holding up a gear with a hash sign on it and a machine whose gears turn a password into a digest" width="280">
</p>

The low-level password hashing and key derivation functions of [go-crypt/crypt](https://github.com/go-crypt/crypt),
which is the library to use if you want to make, parse and check password hashes. This one leaves the format of the
hashes, the choice of parameters and most of their validation to the application.

It is a fork of the parts of [golang.org/x/crypto](https://pkg.go.dev/golang.org/x/crypto) for hashing passwords, and of
[yescrypt-go](https://github.com/openwall/yescrypt-go). It aims to have the features of those parts, with more functions
exported and more uniform signatures, and adds the functions of crypt(3) and LDAP. It depends on `golang.org/x/sys`, and
on testify in its tests.

## Installation

```shell
go get github.com/go-crypt/x
```

Until version 1.0.0, a new minor version can break your code.

## Usage

### Derive a key

Every function takes the password and the salt as bytes, and returns the key without any encoding:

```go
salt := make([]byte, 16)

rand.Read(salt)

key := argon2.IDKey([]byte("password"), salt, 3, 64*1024, 4, 32)
```

Compare keys in constant time:

```go
ok := subtle.ConstantTimeCompare(key, expected) == 1
```

### bcrypt

```go
hash, err := bcrypt.GenerateFromPassword([]byte("password"), 12)

err = bcrypt.CompareHashAndPassword(hash, []byte("password"))
```

### yescrypt

`Hash` takes the setting of a hash, or a whole hash. To check a password, compare the result with the hash:

```go
setting := slices.Concat([]byte("$y$"), yescrypt.EncodeSetting(0, 12, 32), []byte("$"), yescrypt.Encode64(salt))

hash, err := yescrypt.Hash([]byte("password"), setting)

actual, err := yescrypt.Hash([]byte("password"), hash)

ok := subtle.ConstantTimeCompare(actual, hash) == 1
```

### crypt(3)

The functions of `crypt` return the last part of a hash:

```go
salt := []byte("saltsalt")

key := crypt.KeySHACrypt(sha512.New, []byte("password"), salt, 5000)

fmt.Printf("$6$%s$%s\n", salt, key)
```

## Documentation

The official documentation of this library is its
[Go package documentation](https://pkg.go.dev/github.com/go-crypt/x). This README is only an overview.

| Package                                                         | Has                                                                  |
| --------------------------------------------------------------- | -------------------------------------------------------------------- |
| [`argon2`](https://pkg.go.dev/github.com/go-crypt/x/argon2)     | Argon2id, Argon2i and Argon2d                                        |
| [`bcrypt`](https://pkg.go.dev/github.com/go-crypt/x/bcrypt)     | bcrypt, with functions which take a salt or return only the key      |
| [`scrypt`](https://pkg.go.dev/github.com/go-crypt/x/scrypt)     | scrypt                                                               |
| [`yescrypt`](https://pkg.go.dev/github.com/go-crypt/x/yescrypt) | yescrypt, and its encoding of settings and hashes                    |
| [`pbkdf2`](https://pkg.go.dev/github.com/go-crypt/x/pbkdf2)     | PBKDF2 with any hash function                                        |
| [`crypt`](https://pkg.go.dev/github.com/go-crypt/x/crypt)       | SHA-crypt, sha1crypt, md5crypt and the MD5 based function of Solaris |
| [`ldap`](https://pkg.go.dev/github.com/go-crypt/x/ldap)         | The digests of the LDAP `userPassword` attribute                     |
| [`blake2b`](https://pkg.go.dev/github.com/go-crypt/x/blake2b)   | The BLAKE2b hash and BLAKE2Xb, which Argon2 needs                    |
| [`blowfish`](https://pkg.go.dev/github.com/go-crypt/x/blowfish) | The Blowfish cipher, which bcrypt needs                              |
| [`base64`](https://pkg.go.dev/github.com/go-crypt/x/base64)     | The variants of base64 which password hashes use                     |

## Security

- MD5, SHA-1 and the digests of LDAP are fast to guess. `ldap`, and the functions of `crypt` for md5crypt, sha1crypt and
  Solaris, are for checking hashes you already have, and not for new ones.
- bcrypt only uses the first 72 bytes of a password. Unlike golang.org/x/crypto, this library does not return an error
  for a longer one, so check the length if that matters to you.
- Parameters can come from a hash which someone else has written. Limit the memory, iterations and rounds before you use
  them. `argon2` panics if the time or the number of threads is zero.

## Go Version Support Policy

This library officially supports only the versions of go listed below. Other versions of go are not supported and are
not tested. This rule applies at the time of a published release.

- go 1.27
- go 1.26

This library is intended to be used with [Go Toolchains](https://go.dev/doc/toolchain) as indicated by the `toolchain`
directive in the `go.mod`. Go's own [compatibility promise](https://go.dev/doc/go1compat) usually makes upgrading the
toolchain painless.

This library handles a critical element of security in dependent projects, so we prefer security over backwards
compatibility wherever the two conflict.

## Feature Support

Legend: ✅ supported, 🟡 partially supported, ❌ not supported.

| Specification                                                                       | Status | Notes                                                                                               |
| ----------------------------------------------------------------------------------- | :----: | --------------------------------------------------------------------------------------------------- |
| [RFC 9106: Argon2](https://datatracker.ietf.org/doc/html/rfc9106)                   |   🟡   | All three variants of version 1.3. The secret value and the associated data can't be set            |
| [RFC 7914: scrypt](https://datatracker.ietf.org/doc/html/rfc7914)                   |   ✅   |                                                                                                     |
| [RFC 8018: PBKDF2](https://datatracker.ietf.org/doc/html/rfc8018#section-5.2)       |   ✅   | Only PBKDF2, and nothing else of PKCS #5                                                            |
| [bcrypt](https://www.usenix.org/legacy/events/usenix99/provos/provos.pdf)           |   ✅   | Makes hashes with the prefix `$2a$`. See [Security](#security) for long passwords                   |
| [yescrypt](https://www.openwall.com/yescrypt/)                                      |   🟡   | The default flags, with p=1, t=0 and no ROM. `Hash` takes an N from 2^10 to 2^18, and an r up to 32 |
| [SHA-crypt](https://www.akkadia.org/drepper/SHA-crypt.txt)                          |   ✅   | Returns the key. The caller parses the hash, and limits the rounds                                  |
| [RFC 2307: userPassword](https://datatracker.ietf.org/doc/html/rfc2307#section-5.3) |   🟡   | Returns the digest, with or without a salt. The caller adds the scheme and base64                   |
| [RFC 7693: BLAKE2](https://datatracker.ietf.org/doc/html/rfc7693)                   |   🟡   | BLAKE2b, but not BLAKE2s                                                                            |

sha1crypt, md5crypt and the MD5 based function of Solaris have no specification, and are supported too.

## Development

- `scripts/lint.sh` runs the linters.
- `go test ./...` runs the tests.
- `go generate ./...` in `argon2/_asm` and `blake2b/_asm/standard`, which are modules of their own, writes the assembly
  again.

## License

[BSD-3-Clause](LICENSE)

These directories are forks, and their files keep the notices of the original authors. The README of each has the commit
which it is based on. The notice of yescrypt-go is in [yescrypt/LICENSE](yescrypt/LICENSE).

| Directory                      | Copied from                                                                |
| ------------------------------ | -------------------------------------------------------------------------- |
| [argon2](argon2/README.md)     | [golang.org/x/crypto](https://pkg.go.dev/golang.org/x/crypto)              |
| [bcrypt](bcrypt/README.md)     | [golang.org/x/crypto](https://pkg.go.dev/golang.org/x/crypto)              |
| [blake2b](blake2b/README.md)   | [golang.org/x/crypto](https://pkg.go.dev/golang.org/x/crypto)              |
| [blowfish](blowfish/README.md) | [golang.org/x/crypto](https://pkg.go.dev/golang.org/x/crypto)              |
| [pbkdf2](pbkdf2/README.md)     | [golang.org/x/crypto](https://pkg.go.dev/golang.org/x/crypto)              |
| [scrypt](scrypt/README.md)     | [golang.org/x/crypto](https://pkg.go.dev/golang.org/x/crypto)              |
| [yescrypt](yescrypt/README.md) | [github.com/openwall/yescrypt-go](https://github.com/openwall/yescrypt-go) |

## Thanks

The mascot is based on the Go gopher, designed by [Renée French](https://reneefrench.blogspot.com/) and licensed under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
