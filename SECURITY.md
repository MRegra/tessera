# Security Policy

## Supported versions
Tessera is pre-1.0; only the latest `0.x` release gets fixes.

## Reporting a vulnerability
Please **do not** open a public issue for a vulnerability. Email **sobatistacyber@gmail.com** with details and a
proof of concept if you have one. You'll get an acknowledgement within a few days.

## Scope and threat model
Tessera is a **teaching** implementation of end-to-end encrypted shared albums. Its cryptographic design is the
interesting part and is taken seriously: the directory and storage hosts never see plaintext, catalogs are signed and
rollback-protected, and removed members lose access to new content. The full threat model, including what it does
**not** protect against, is in [docs/SPEC.md](docs/SPEC.md#threat-model).

Known limits of `0.1.0`, by design for the demo: the directory speaks **plain HTTP** (deploy it behind TLS), keeps its
state **in memory**, and members learn each other's public keys from the directory (compare fingerprints out of
band). These are on the [roadmap](ROADMAP.md).

## Login/registration throttling behind a reverse proxy
`TesseraServer` caps how many `/v1/login` and `/v1/register` attempts it will accept per minute from one client
address, so a flood can't force repeated PBKDF2 derivations under the directory's single lock (see
[docs/SPEC.md](docs/SPEC.md#operations)). By default that key is the caller's own socket address — the one thing an
attacker can't get for free.

**If you deploy behind a reverse proxy** (as recommended above), every request's socket address is the proxy's, not
the real client's. Left on its default, the throttle then collapses into **one budget shared by every client behind
that proxy**: an attacker with no credentials could send wrong-password logins and rate-limit every account, at the
cost of nothing but their own share of that budget (F-3492).

To fix this, you must do **both**:
1. Put exactly **one** reverse proxy you control in front of the server, and have it write the address it actually
   accepted the connection from into `X-Forwarded-For`. The server keys on the **rightmost** entry, the one that
   proxy wrote, so both "set" (`proxy_set_header X-Forwarded-For $remote_addr;`) and nginx's default "append"
   (`$proxy_add_x_forwarded_for`) are safe: anything a client puts in the header ends up to the left and is ignored.
2. Start the server with `TESSERA_TRUST_FORWARDED_FOR=true` (or construct `TesseraServer` with
   `trustForwardedFor = true` when embedding it).

**Never** set `trustForwardedFor = true` unless your proxy does this. If the header can reach the server unmodified
from the client, or appended to by a chain of more than one hop you don't control, an unauthenticated client can
put any value it likes in it — including a victim's real address — and target that victim's throttle budget
directly, which is worse than the shared-bucket problem this setting exists to fix.
