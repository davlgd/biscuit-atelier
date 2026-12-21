# Atelier Biscuit

Issue a Biscuit on your computer, delegate a subset of its rights and present a sealed copy to an ESP32-C5 over USB or a phone on the board's own Wi-Fi. The chip verifies the token and checks its own state before operating its temperature sensor. It measures **chip temperature**. It stores a count and the last sample in RAM. The two French interfaces use no remote assets.

**Use an isolated demonstration board and disposable grants.** The USB host is the administrator. Anyone on the computer with access to the bridge can issue grants or clear revocations. The phone page uses plain HTTP on a private access point. Anyone who obtains a grant can present it. A sealed copy prevents further delegation of that copy. It does not prevent copying, replay or use of the original. Never use these tokens, network settings or firmware in production.

## Try it

With a provisioned board, start [the local dashboard](http://127.0.0.1:8765/) from one terminal. Close other serial monitors. Use the exact address and one browser tab.

```sh
export PORT=/dev/cu.usbmodem101
build/atelier-venv/bin/python examples/atelier/demo.py --port "$PORT"
```

1. In **Émettre**, choose **Ed25519** (default), **ECDSA P-256** or **ECDSA P-384**. Select **Créer un parcours guidé**. The Rust issuer creates a new authority and five children. The tree shows parentage. Expand the blocks to see signed Datalog and a short hexadecimal reference for each block.
2. Follow the ten actions. The team records a sample. Its reader fails to record and can read the unchanged count. A grant for the other station fails. The owner opens a 30-second window for the visitor. The board evaluates the window at request start using its monotonic clock. If you miss it, repeat the opening step.
3. Confirm revocation over USB. The reader inherits the revoked team block. A sibling that requires a saved sample still works. The guide can then create a fresh, independent read-only grant for the phone.

### Explore the three steps

1. **Émettre** signs a new independent grant with the rights and algorithm you choose. Changing **Algorithme de signature** affects future grants, including the guided tour and its independent phone grant. Imported tokens, appended blocks and sealed copies keep the original algorithm. To start from an existing file, choose **Importer un fichier**. The selected grant is shown by the station. Selecting another grant changes which token will be presented on the next action.
2. **Restreindre** adds one signed block to a copy of the active grant. The parent stays unchanged. Select **Revenir au parent** to create a different branch. Repeating the same restriction from the parent creates an independently revocable sibling. The editor explains disabled choices. The issuer reconstructs its fixed vocabulary from the verified chain on every append, including after import. It rejects duplicate conditions, contradictory stations and operation checks that would leave zero rights or remove none. A read-and-record grant can still narrow to read-only. Other signed policies can be inspected, but the editor only extends chains it recognizes. The station makes the actual access decision.
3. **Partager** presents a sealed copy by QR. **Sceller une copie** creates a final node with the same block identifiers. **Exporter** saves the selected token as base64url text. Keep open files private. A holder can delegate offline with the public verification key and the open token. Import parents first to link branches in the selector. Revoking a block also revokes every sealed copy with that block.

### Watch the station

**Journal de la station** shows the last 20 decisions in board RAM, newest first. The desktop reads a snapshot over USB every 2.5 seconds while visible and idle. Filter on **HTTP uniquement** to see phone requests and internal HTTP tests. The latest HTTP decision also appears on the station panel. All copies sharing the same terminal block share its displayed reference. A short reference helps match entries to local grants, never to people. The Mac estimates local times from elapsed time on the board. Expand a row for the verified algorithm, 16-digit display reference and diagnostics. Ed25519 uses the first eight bytes of the signature. ECDSA uses the last eight to avoid the common DER header. Only the complete identifiers are used for revocation. An unverified token has no reference or algorithm in the journal.

Only successful reads and recordings include a temperature. The [internal sensor](https://docs.espressif.com/projects/esp-idf/en/stable/esp32c5/api-reference/peripherals/temp_sensor.html) tracks changes inside the chip. Its approximate readings can exceed room temperature. No temperature offset is applied.

Reloading the page drops the in-tab grants and local revocation markings. The board keeps its history until restart, even if the revocation list is cleared. The journal includes invalid tokens presented for a recognized operation. It excludes polls and transport frames discarded before dispatch. It stores no bearer tokens. The history is part of the station. USB has a separate 4,109-byte frame for the snapshot. HTTP clients cannot fetch the journal.

With RGB enabled, a successful read or opening flashes green. A saved sample flashes blue, a refusal or error red, and a revoked grant purple. The returned decision is authoritative. After a lost response check the count before trying a write again. The bridge never retries an action automatically.

## Use a phone without the computer

1. Select **Créer un QR de lecture seule** at the end of the tour. Alternatively, issue a new **read-only** grant and select **Partager sur téléphone**. Keep the two QR codes private. The first joins the WPA2 network. Stay connected when the phone reports no Internet.
2. Scan the second code in a browser. It opens `http://192.168.4.1/` with the sealed token in the URL fragment. The page removes that fragment and keeps the token in memory. Scanners and browsers may retain the original URL. If the code is too dense, transfer **Fichier scellé** privately, open the address manually and load the file.
3. Read, then try to record. The board should grant only the read. The page sends a sealed token with each operation. No account, upstream network or computer is required once the board has power and the phone has the grant.
4. To demonstrate persistence, revoke that branch over USB and try the same file again. Power the board independently, reconnect and reload the file. The revocation remains. Restarting clears the window and all measurements. **Maintenance → Effacer les révocations** requires typing `CLEAR` over the USB dashboard and makes previously revoked tokens eligible again. It also closes the window.

## Build from the repository root

Use a Unix host with Python 3.10 or later, Rust, Cargo, curl, shasum and the [sibling verifier checkout](../../README.md#run-locally). The host build uses the checked biscuit-auth 7.0.0 archive and its lockfile. Choose the verifier at build time.

```sh
python3 -m venv build/atelier-venv
build/atelier-venv/bin/python -m pip install segno==1.6.6 pyserial==3.5
sh examples/atelier/issuer.sh
PATH="$PWD/build/atelier-venv/bin:$PATH" sh examples/atelier/test.sh
```

The test exercises each C and Rust pairing. They share the firmware's authorization code, with simulated peripherals, storage and clocks. It checks delegation with only the public key, file and QR generation, sealing, refusals, six blocks, persistence, full storage, sensor failures and both station names.

Install rust-src and activate ESP-IDF 6.1.1. Keep the existing key and network settings private. Build for one station. Use `B` in place of `A` for the other station. Build and flash the same configuration before starting the bridge. The default leaves GPIOs alone. Set `STATION_RGB=ON` only for the confirmed GPIO27 RGB wiring with RGB order.

```sh
sh examples/atelier/build.sh A c
```

**Keep the ignored build directory private.** It contains the issuer keys, access point password and firmware. The issuer creates a local key for each algorithm once. Both firmware images include just their public keys (32, 33 and 49 bytes respectively) and the network configuration. Rebuilding retains the keys. Removing the directory also removes these settings and the Python environment. Starting from scratch rotates the issuer and password and requires reflashing. Old grants then fail verification. Flashing does not clear the revocation partition.

### Upgrading from 0.2

Keep the existing private build directory and rerun `sh examples/atelier/issuer.sh`. This preserves the Ed25519 key pair and provisions the two ECDSA key pairs. Rebuild and install each station with the same issuer before using the new dashboard. Existing Ed25519 grants work with the same root. For a public-only delegation directory, supply `public.bin`, `public-p256.bin` and `public-p384.bin` alongside the issuer executable.

Both engines read the original version 1 revocations without writing at boot. The next successful addition or explicit clear writes version 2. An older station cannot read version 2. Keep a verified backup before upgrading and account for any newer revocations before rollback. Never erase the list to fix a version mismatch.

### Install on a dedicated ESP32-C5

Use the native USB Serial/JTAG connector, at least 4 MiB of compatible flash and an authorized board whose existing firmware can be replaced. This layout uses a 2 MiB app partition at `0x10000` and reserves 24 KiB at `0x300000` for a dedicated NVS partition. Confirm the latter is unused before the first installation. Adjust the port to match the board. The following commands verify the chip and compare the reserved area against erased flash without writing it. Skip the blank check only on an existing Atelier installation with this layout.

```sh
export PORT=/dev/cu.usbmodem101
python -m esptool --chip esp32c5 --port "$PORT" flash-id
python -c 'from pathlib import Path; Path("build/atelier/blank.bin").write_bytes(b"\xff" * 0x6000)'
python -m esptool --chip esp32c5 --port "$PORT" verify-flash 0x300000 build/atelier/blank.bin
```

The example below installs A with C. Use the exact engine and board suffix for your own build. Stop on any mismatch. This replaces the bootloader, partition table and application. It needs no full erase.

```sh
(cd build/atelier/idf-c-A && python -m esptool --chip esp32c5 --port "$PORT" write-flash @flash_args)
```

## Boundaries and checks

The C build uses a 32 KiB arena. It calls the pinned header’s internal bounded parser for framing and routing, then the one-call verifier on the same input. Recheck that internal API on upgrades. Its peak is the arena high-water mark. The two builds share the issuer, phone page, bridge and USB protocol.

- The authority signs `right` facts. The board selects one of three fixed policies and adds typed facts for `station`, `operation`, `saved` and `window`. Only a successful allow decision can operate the sensor or change the window. A station accepts only a sealed chain using one algorithm throughout and its matching configured root. Root key IDs and external signers are disabled. The station selects its own verification policy. It never trusts a dashboard algorithm hint.
- In the Rust firmware, a single mutex serializes the HTTP and USB tasks. USB reserves 16 KiB and HTTP reserves 12 KiB. They submit one request at a time to the same 56 KiB worker, which owns the Rust station. A request may time out waiting for the lock. After handoff the caller must wait for completion. Never terminate it while the worker has access to its buffers. The device limits requests to 2,048 base64url characters, 1,536 decoded bytes and six total blocks. C limits the initial parse to six blocks. Rust checks the count after bounded verification and before any action. Evaluation may exhaust an independent pool sooner. The decision timer starts after base64 decoding. The legacy peak field reports nominal buffer sizes (decoded token, signature scratch, plus Workspace when evaluated). It is neither the stack watermark nor an arena peak. The failed field indicates a failed check. The legacy stage and resource fields stay at zero. A failed verification returns invalid, where C may return error. The stack figure is the station worker’s minimum remaining stack, in bytes.
- USB revocation verifies the chain and copies the last signed block's full identifier. Up to 16 identifiers survive reboot on **that board**. Version 2 uses a version byte, count byte and up to 16 records of algorithm tag (0 Ed25519, 1 P-256, 2 P-384), byte length and full signature. The maximum is 1,698 bytes. Both engines match equivalent ECDSA identifiers. A branch already blocked by an ancestor consumes no extra slot. A full list rejects new entries. A failed write blocks normal operations until successful clearing or a restart with readable storage. This demo assumes trusted physical storage and does not protect against erasure or rollback.
- **Maintenance → Lire par HTTP interne** performs a read through the board's loopback HTTP server. This checks the handler without switching the computer's network. Wi-Fi association and QR scanning require an actual phone.
