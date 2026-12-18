# Changelog

## Unreleased

- Record H3 packet statistics only during the handshake by default. This reduces tracing overhead for providers on all platforms when no other connection-lifetime trace is active. Upstream measured about 2.8 KB of qlog allocations in a 4.9 KB stream round trip and 0.95 KB in a 4.4 KB datagram round trip before this change.
