# API-SENTINEL — Kernel Blocker (M1)

Rust, Aya and eBPF/XDP-based IPv4 source-address blocklist component.

## Features

- XDP packet filtering for IPv4 Ethernet frames.
- BPF hash map: `BLOCKED_IPS`.
- Maximum capacity: 1024 IPv4 addresses.
- Matching source addresses return `XDP_DROP`.
- Other supported traffic returns `XDP_PASS`.
- Rust userspace controller commands: `block`, `unblock`, `list`.
- Map declared using Aya `HashMap::pinned()`.

## Architecture

The userspace controller manages the `BLOCKED_IPS` map.
The XDP program extracts the IPv4 source address and checks the map.
M1 performs packet-level filtering; HTTP parsing and API security detection
belong to higher-level API-SENTINEL components.

## Requirements

- Linux with eBPF support
- Rust stable and nightly toolchains
- Nightly `rust-src` component
- LLVM/Clang
- `bpf-linker`

Current development environment uses LLVM 23:

    export LLVM_PREFIX=/usr/lib/llvm-23
    export PATH="$LLVM_PREFIX/bin:$HOME/.cargo/bin:$PATH"

## Compile-only verification

Format check:

    cargo +nightly fmt --all -- --check

Userspace and embedded eBPF build:

    cargo build -p kernel-blocker --release

Standalone eBPF build:

    cargo +nightly build -Z build-std=core --target bpfel-unknown-none --release -p kernel-blocker-ebpf

These commands compile the project. They do not attach XDP to a network
interface. Do not use `cargo run` for compile-only verification.

## Limitations

- IPv4 only; IPv6 is not implemented.
- VLAN-tagged Ethernet frames are not parsed.
- Blocklist capacity is fixed at 1024.
- Malformed or truncated packets follow a fail-open path.
- Runtime map persistence and packet-filter behaviour have not been verified.

## M5 integration

The M5-to-M1 transport and request/response contract is pending agreement
with the M5 implementation. The intended architecture is for M5 to send
block decisions to the M1 userspace controller.

## License

Userspace code: MIT or Apache-2.0.
eBPF code: GPL-2.0 or MIT.
