# CHANGELOG
The format is based on [Keep a Changelog](https://keepachangelog.com/), and this project adheres to [Semantic Versioning](https://semver.org/).

## 1.1.0 - 2026-12-15
### Added
- [@wreszelewski]: Tokens signed with `RS256` are now accepted in addition to `ES256`. Any other algorithm is still rejected with `TOKEN_SIGNATURE_INVALID`, and the algorithm must match the type of the JWKS key selected by the token's `kid`.

## 1.0.1 - 2026-11-26
### Added
- [@mdulawa]: Added support for Node v26.

## 1.0.0 - 2026-09-16
### Added
- [@wreszelewski]: Initial version of `RingToken`. Verifies and exchanges Ring platform tokens, always against the PROD environment.
