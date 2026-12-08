# fingerprint — drift-conformance harness for the Chrome tcp/udp work

> Owner, 2026-10-07: "We need tests for the chrome tcp/udp work to prevent
> tcp/udp drift. Ideally the test would put chrome in a docker and capture the
> handshake packets, and compare them to our packets for the same local test
> endpoint."

This package is that harness. It fails a test — instead of a censor's filter —
when what connect emits drifts from what real Chrome emits: the TLS ClientHello
of the normal and resilient dialers (`net_tls_hello.go`), the QUIC Initial of
the udp carriers and h3 dialers (`net_quic_version.go`), and, as their branches
land, the extender camouflage carrier hello and the IPREAL egress SYN.

## Two layers, so CI stays hermetic

### Layer A — hermetic golden gate (normal `go test`, no Docker, no root)

A versioned golden fixture is captured once from a named Chrome version
(`testdata/fingerprints/chrome-<version>-clienthello.bin`). Fast deterministic
tests point connect's own dialer at the **same** local endpoint the golden was
captured from, capture the emitted bytes the same way, and compare the
**discriminating fields** — not raw bytes. GREASE (RFC 8701) is randomized per
connection and is normalized, never matched literally.

What Layer A gates today:

| Surface | Where | Status |
|---|---|---|
| TLS ClientHello (normal + resilient dialers) | `../net_tls_hello_conformance_test.go` | **wired** (merged) |
| QUIC Initial version/shape (QuicVersionPolicy) | `../net_quic_initial_conformance_test.go` | **wired** (merged); transport params + frame layout = next increment |
| Extender camouflage carrier hello | `../net_tls_hello_conformance_test.go` (`TestExtenderCamouflageHelloConformance`) | **wired** — Chrome 158 profile, with the extender session-ID length checked separately |
| Real-browser hello (carrier + probe paths) | `real_golden_test.go`, `../extender/extender_camouflage_realhello_test.go` | **wired** — the committed real Chrome golden is fed through the actual peek, auth and splice paths |
| Egress SYN / IP TTL (JA4T) | `../net_tls_hello_conformance_test.go` (skipped) | placeholder — waits on the IPREAL egress impl (Layer B, root) |

The diff engine (`diff.go`) separates two kinds of field:

- **parrot fields** come from the uTLS Chrome profile: cipher suites, supported
  groups and their key shares (including the post-quantum `X25519MLKEM768`),
  signature algorithms, supported versions, the extension **set**, trust anchors payload and
  GREASE / pre_shared_key structure. A drift here means the parrot fell behind
  real Chrome; the golden is ground truth.
- **dial-path fields** are connect's own, never Chrome's: the server name, the
  ALPN list, the application-settings (ALPS) extension and the pre_shared_key.
  connect sets these per dial path, so they are compared against what the path
  should present, not against the golden's one capture.

Chrome shuffles its **extension order** per connection, so the extension
comparison is set-based (sorted, GREASE-normalized) with structural GREASE/PSK
position checks — the JA4 approach. The cipher, group, signature-algorithm and
version lists, which Chrome does **not** shuffle, are compared in order
(GREASE-normalized): a changed GREASE value does not fail, a moved GREASE slot
does. Real Chrome 156 opens signature_algorithms with a GREASE value too, so
two captures of one Chrome diff clean there.

### Layer B — Browser refresh and drift checks

`capture/` (built behind the `fingerprint_capture` tag; `capture.sh` wraps it)
runs an installed Chrome binary or a pinned Docker image against the same endpoint,
captures Chrome's TLS ClientHello and QUIC Initial **at the endpoint** (the raw
first flight on the accepted conn / the first UDP datagram — no tcpdump, no
root), regenerates the Layer-A goldens stamped with the Chrome version, and
diffs the current Chrome against the committed goldens, printing which fields
drifted. The TCP SYN + IP TTL layer is captured with tcpdump (this part needs
root).

## The shared local endpoint

`endpoint.go` (TLS/TCP) and `quic_endpoint.go` (QUIC/h3) are a TLS 1.3 + h2 +
http/1.1 (+ h3) server certified for the documentation name `endpoint.example`
by a private CA. It offers the default Go group set, which from Go 1.24 includes
`X25519MLKEM768`, so a client emits its post-quantum key share and completes in
one round trip. It records each connection's first flight before its server
reads it. Both real Chrome and connect's dialer hit it.

## Hard realities (honor these)

- **TLS ClientHello & QUIC Initial goldens = real Chrome, captured at the
  endpoint, hermetic.** High value, low cost. The QUIC long-header **version**
  is in the clear and is the primary udp drift signal (a version 2 Initial is
  not decrypted by the GFW/TSPU version 1 parsers; see `net_quic_version.go`).
- **QUIC transport parameters and CRYPTO-frame layout are inside the
  AEAD-encrypted Initial.** Reading them needs the Initial keys derived from the
  version salt and the destination connection id (RFC 9001 / RFC 9369). The
  wired QUIC test covers the version, the packet-type code and the 1200-byte
  padding, which are observable without decryption; the transport-parameter and
  frame comparison is the next increment.
- **TCP SYN / IP TTL (JA4T) ground truth is the OS KERNEL, not Chrome.** Docker
  shares the host (Linux) kernel, so Docker-Chrome yields ONLY the Linux SYN
  profile. Windows/macOS/Android/iOS JA4T goldens MUST come from real-OS
  captures or a published p0f/JA4T database. Do not claim Docker-Chrome produces
  a Windows SYN.
- **Chrome updates change the fingerprint by design.** Layer A pins a versioned
  golden; Layer B is the alarm that says "refresh the golden and the parrot." A
  drift failure is informative, not a flake — the message names the drifted
  field and the golden's Chrome version.

## Golden provenance

The conformance gate uses `testdata/fingerprints/chrome-158-clienthello.bin`,
captured from desktop Google Chrome 158.0.8127.107 for Linux. The metadata file
beside it identifies the browser build and capture method. The gate checks
the Chrome wire fields, including extension `0xca34` and its trust anchor
identifiers. It omits ML-DSA signature schemes `0x0904` through `0x0906` from the
expected signature list because uTLS cannot verify them. GREASE and the
dialer's application protocols follow the comparison rules above.

The Chrome 156 desktop capture remains a fixture for the extender's peek,
authentication and splice paths. The synthetic Chrome 133 fixture still
checks the unmodified uTLS generator.

New default strategy settings select `chrome`. Set `URNETWORK_TLS_HELLO=go` for
the Go hello. The settings resolver accepts `chrome`, `on`, `1`, `true`, and
`yes`, or `go`, `off`, `0`, `false`, and `no`, ignoring case and surrounding
whitespace. A recognized stored value takes precedence over the environment.

## Refresh runbook

Two routes capture the real TLS ClientHello golden: a **local browser** already
installed or unpacked locally, or **Docker** Chrome. Both write
`testdata/fingerprints/chrome-<version>-clienthello.bin` plus a
`...-clienthello.meta.json` sidecar with the version metadata.

```sh
# From the connect module root.

# 0. Local-browser capture (no Docker): run a Chrome/Chromium already installed
#    on this machine against the local endpoint, read its version, write the
#    version-stamped golden + metadata, and diff against the desktop golden.
#    "auto" finds Chrome/Chromium/Brave/Edge; or pass an explicit binary path.
go run -tags fingerprint_capture ./fingerprint/capture -local-browser auto
go run -tags fingerprint_capture ./fingerprint/capture \
    -chrome-binary "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"

# 1. Regenerate the committed synthetic golden (no Docker) — sanity only.
./fingerprint/capture/capture.sh --synthetic

# 2. Docker route: capture the real TLS ClientHello golden and diff vs the
#    committed golden. Writes testdata/fingerprints/chrome-<version>-clienthello.bin
#    and prints exactly which fields drifted.
./fingerprint/capture/capture.sh --chrome-version <version> --chrome-image <image@digest>

# 3. Also capture the QUIC Initial golden (forces Chrome onto h3).
./fingerprint/capture/capture.sh --chrome-version <version> --quic

# 4. The Linux SYN / IP TTL (JA4T) layer (root): capture the first SYN with
#    tcpdump and read its IP TTL + TCP options. Linux profile ONLY.
sudo ./fingerprint/capture/capture.sh --chrome-version <version> --syn
```

Point `LoadChromeClientHelloGolden` and the capture comparison at the new
reference in `golden.go`. Update the Chrome profile to match the changed fields
and run the conformance tests.

## When Chrome drifts

The weekly Chrome hello workflow compares three captures of Chrome for
Testing Stable against the desktop golden. It tolerates the additional
extension `0x12e0` only with the payload `0000`. When all three captures drift,
the workflow opens or updates one issue with the changed fields. Capture
failures fail the job.

For scripts, build the capture command with `go build -tags fingerprint_capture`
and invoke the binary with `-fail-on-drift`. Exit status 3 means the capture
succeeded and detected drift. Status 1 means the capture failed. Use
`-golden-dir` to keep comparison captures outside the fixture directory.
