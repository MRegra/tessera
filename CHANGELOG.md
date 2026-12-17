# Changelog

All notable changes to Tessera are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and Tessera uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]
### Added
- Directory server: a per-user cap of 20 live sessions (oldest evicted first), so an authenticated user can no
  longer create unlimited sessions.
- HTTP server: login throttling of 10 attempts per minute per **client address** (checked before the request body
  is even read), so a flood of login attempts can't hammer the directory's PBKDF2 derivation. Keyed on the address,
  not the user id named in the request — that id is attacker-controlled and often public, so throttling by it would
  let anyone lock a real account out of login indefinitely.
- HTTP server: the same per-client-address throttle now also guards `/v1/register` (10 attempts per minute), so an
  unauthenticated flood of brand-new user ids can no longer force repeated full PBKDF2 derivations under the
  directory's lock either (F-3492).
- HTTP server: an explicit, opt-in `trustForwardedFor` constructor flag (or `TESSERA_TRUST_FORWARDED_FOR=true` for
  the shipped `main`) reads the real client address from the **rightmost** entry of `X-Forwarded-For` for both
  throttles, for deployments behind a single reverse proxy you control. Off by default — see SECURITY.md.

### Fixed
- Directory server: expired sessions are purged on login, so tokens that are never presented again no longer
  accumulate in memory.
- HTTP server: the login/register throttles previously keyed on the caller's socket address with no way to say
  otherwise, and the shipped `main` had no way to turn the opt-in on even when a proxy was configured correctly —
  so the shared-bucket problem persisted in the one deployment the opt-in was written for. `main` now reads
  `TESSERA_TRUST_FORWARDED_FOR`. Documented and fixed via the `trustForwardedFor` opt-in above; the previous claim
  that the throttle alone made a flood harmless "whatever topology" is corrected accordingly in docs/SPEC.md.
- HTTP server: the `trustForwardedFor` opt-in previously keyed on the **leftmost** `X-Forwarded-For` entry, which is
  client-supplied whenever the proxy appends rather than overwrites the header (nginx's default
  `$proxy_add_x_forwarded_for`) — letting a caller rotate it to bypass the throttle entirely or spend a victim's
  budget. It now keys on the rightmost entry, the one the trusted proxy itself wrote, which is safe under both
  "set" and "append" proxy configurations.

## [0.1.0] - 2026-10-11
### Added
- **Member identities**: RSA-3072 (OAEP/SHA-256) for receiving album keys, Ed25519 for signing; fingerprints for
  out-of-band verification.
- **Album keys** (AES-256-GCM) with epochs, wrapped per member; a new member receives every epoch, so they can read
  the album's history.
- **Signed, encrypted catalogs** per member, rejecting forgery, edits, header swaps, catalogs from other albums and
  rollbacks.
- **Remove + rotate** as one atomic directory operation, with the new key wrapped for exactly the remaining members.
- **Directory server** over HTTP+JSON: PBKDF2 password hashing, random 256-bit sessions with expiry, membership-based
  authorization, non-members can't see that an album exists.
- Storage backends: in-memory and local folder.
- `tessera-cli` demo; 32 tests (crypto, catalogs, directory rules, end-to-end over HTTP).
