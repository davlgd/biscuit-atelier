#!/bin/sh
# Use the release crate and its locked dependencies.
set -eu
umask 077
mkdir -p build/atelier
file=build/biscuit-auth-7.0.0.crate
if [ ! -f "$file" ]; then
    curl -fsSL "https://static.crates.io/crates/biscuit-auth/biscuit-auth-7.0.0.crate" -o "$file"
fi
echo "b98389a2e862dbf5439960e340fe708aee319e6eacaa360b4426afb1cc859f6e  $file" | shasum -a 256 -c -
tar -xzf build/biscuit-auth-7.0.0.crate -C build/atelier
crate=build/atelier/biscuit-auth-7.0.0
cp examples/atelier/issuer.rs "$crate/issuer.rs"
printf '\n[[bin]]\nname="issuer"\npath="issuer.rs"\n' >> "$crate/Cargo.toml"
cargo build --locked --manifest-path "$crate/Cargo.toml" --bin issuer
cd build/atelier
./biscuit-auth-7.0.0/target/debug/issuer init
