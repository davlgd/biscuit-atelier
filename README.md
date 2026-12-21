# Biscuit Atelier

Run a delegation workshop with a shared French dashboard and an official Biscuit 7 issuer. Each ESP32-C5 decides locally using either [biscuit-c](https://github.com/davlgd/biscuit-c) or [biscuit-embedded](https://github.com/davlgd/biscuit-embedded). The board can work offline with a phone. Use disposable tokens on an isolated network.

In **Émettre**, choose **Ed25519** (default), **ECDSA P-256** or **ECDSA P-384**. Both station builds accept all three. No rebuild is needed to change the selection. Delegating, importing and sealing keep the original algorithm. The dashboard and phone show the algorithm confirmed by the station.

## Run locally

Place the three checkouts side by side. The Cargo lockfile does not pin the sibling directory. Use Rust 1.100.1, Python 3.12 and Clang with ASan and UBSan.

```sh
git clone -b v0.13.0 https://github.com/davlgd/biscuit-c.git
git clone -b v0.4.0 https://github.com/davlgd/biscuit-embedded.git
git clone https://github.com/davlgd/biscuit-atelier.git
cd biscuit-atelier
python3 -m venv build/atelier-venv
build/atelier-venv/bin/python -m pip install segno==1.6.6 pyserial==3.5
sh examples/atelier/issuer.sh
cargo test --locked
cargo test --locked --release
PATH="$PWD/build/atelier-venv/bin:$PATH" sh examples/atelier/test.sh
```

The tests use two independent station processes. Each of the four C/Rust pairings runs the same twelve scenarios. A single sealed copy can be read by both. A restriction to A denies B. Revoking on A leaves the copy usable on B. Tests use synthetic peripherals and clocks. They also move revocation records between engines and exercise both ECDSA identifiers returned by Biscuit 7.

## Try a third-party attestation

After the issuer build, run this stand-alone exercise on the host.

```sh
./build/atelier/biscuit-auth-7.0.0/target/debug/issuer attestation
```

The issuer grants recording on condition that a designated laboratory certifies
calibration of station A. The laboratory receives a third-party request and signs
a block. Only its assertion for A satisfies the check. The program also
verifies the refusals for a missing assertion, a different laboratory and a
certificate for B. It uses fresh keys and the official Biscuit 7 verifier for
each run. It never uses the station issuer key or sends grants to a board.
The station policies continue to reject external signatures.

## Run on hardware

See the [single-board trial](C5.md) for observed decisions, timings and memory use.

Read the [installation and recovery notes](examples/atelier/README.md) before touching flash. Use an active ESP-IDF 6.1.1 environment with rust-src. The Rust build uses the official Dalek packages. Build one or both images from this checkout.

```sh
sh examples/atelier/build.sh A c
sh examples/atelier/build.sh B rust
```

Connect an installed station with `--port`. Optionally add a second one with `--peer`. Substitute actual serial devices.

```sh
build/atelier-venv/bin/python examples/atelier/demo.py --port /dev/ttyACM0 --peer /dev/ttyACM1
```

Upgrade the dashboard and stations together. Read the [storage migration notes](examples/atelier/README.md#upgrading-from-02) before writing revocations.

Open [the dashboard](http://127.0.0.1:8765/). Select a grant and choose **Comparer les deux stations**. Each board receives the same sealed read over USB. Results show the station, verified algorithm, status, device timer, free heap and minimum task stack margin. Timers and task stacks cover different work in C and Rust. These readings illustrate individual requests. Use controlled benchmarks for performance claims.

Only the primary station receives management commands. Revocation and history are local to each board. A comparison is sequential and cannot roll back a previous read. The phone QR uses the primary station's network file. Never publish build directories, tokens, credentials or binaries. This demo trusts USB and uses plain HTTP on the local radio network.

## Contribute

Adapted from [the original C workshop](https://github.com/davlgd/biscuit-c/tree/2b1c747580702fc6dfb6d331eca8e4973e9c48ef/examples/atelier). See [Apache-2.0](LICENSE) and [review rules](AGENTS.md). AI-assisted contributions are welcome without mandatory disclosure. Contact the maintainer privately about security issues.
