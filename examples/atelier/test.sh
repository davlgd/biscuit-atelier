#!/bin/sh
set -eu
umask 077
./build/atelier/biscuit-auth-7.0.0/target/debug/issuer attestation
cargo build --locked --release --bin host
for board in A B; do
    "${CC:-clang}" -std=c17 -I../biscuit-c -Ibuild/atelier -DSTATION_NAME="\"$board\"" \
        -Wall -Wextra -Wconversion -Wshadow -Wvla -Werror -fno-strict-aliasing \
        -fsanitize=address,undefined -fno-sanitize-recover=all -O1 -g \
        examples/atelier/host.c -o build/atelier/host-c-"$board"
    printf '#!/bin/sh\nexec ./target/release/host %s\n' "$board" > build/atelier/host-rust-"$board"
    chmod 700 build/atelier/host-rust-"$board"
done
for a in c rust; do
    for b in c rust; do
        echo "Station A ($a) and station B ($b)"
        STATION_A=$a STATION_B=$b python3 examples/atelier/test.py
    done
done
