# DHT-RPC Wireshark prototype

This is a compact proof of work prepared for Tether's **DHT-RPC and HyperDHT in Wireshark** bounty application:

https://tether.dev/grants/bounties/3122074009/

It is deliberately a prototype, not a claim that the mainline bounty is complete. It demonstrates source-level understanding of the current `holepunchto/dht-rpc` v6 wire header and produces useful fields for real packet captures.

## Files

- `dht_rpc.lua` — Wireshark Lua heuristic dissector for DHT-RPC v3 request and response payloads.
- `test_vectors.js` — dependency-free parser tests using byte vectors generated with the upstream `compact-encoding` package.

## Current coverage

- request (`0x03`) and response (`0x13`) headers;
- compact unsigned integers;
- transaction ID and destination IPv4 endpoint;
- optional ID, token, target, closer-node array, error, and value fields;
- internal command labels (`PING`, `PING_NAT`, `FIND_NODE`, `DOWN_HINT`, `DELAYED_PING`);
- truncation and malformed-length diagnostics;
- conservative UDP heuristic registration plus **Decode As** support.

## Run the vector tests

```text
node test_vectors.js
```

Expected output:

```text
ok - 4 upstream-compatible DHT-RPC vectors
ok - truncation is rejected
```

## Load the prototype in Wireshark

Copy `dht_rpc.lua` into a personal Wireshark plugin directory, reload Lua plugins, then either:

1. use **Analyze → Decode As** for the relevant UDP payload; or
2. allow the strict heuristic to recognize payloads beginning with the DHT-RPC v3 request/response byte.

The production bounty implementation should be a reviewed C dissector with checked-in PCAP fixtures, `tshark` assertions, request/response tracking, fuzz coverage, a clean handoff from UDX, HyperDHT schema decoding, documentation, release notes, and an upstream Wireshark merge request.

## Source basis

- https://github.com/holepunchto/dht-rpc/blob/master/lib/io.js
- https://github.com/holepunchto/dht-rpc/blob/master/lib/commands.js
- https://github.com/holepunchto/hyperdht/blob/master/lib/messages.js
- https://www.wireshark.org/docs/wsdg_html_chunked/ChapterDissection.html

