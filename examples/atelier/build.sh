#!/bin/sh
# From the repository root in an active ESP-IDF environment.
set -eu
umask 077
engine=${2:-rust}
case "$engine" in c|rust) ;; *) echo "Choose c or rust" >&2; exit 2 ;; esac
python3 examples/atelier/configure.py "${1:-A}"
out="$PWD/build/atelier"
if [ "$engine" = rust ]; then
(
    cd firmware
    # Hidden LLVM flags were measured with this toolchain only.
    set --
    case "${ATELIER_RV32_PROFILE:-auto}" in
        auto)
            if rustc -Vv | grep -Fqx 'rustc 1.100.1 (20ddd0171 2026-11-25)' &&
               rustc -Vv | grep -Fqx 'LLVM version: 23.1.5'; then
                set -- -Cllvm-args=--pre-RA-sched=list-hybrid -Cllvm-args=--riscv-disable-cost-per-use -Cllvm-args=--enable-post-misched=true
            fi
            ;;
        reference) ;;
        *) echo "Use auto or reference for ATELIER_RV32_PROFILE" >&2; exit 2 ;;
    esac
    if test "$#" -gt 0; then
        echo "Using measured LLVM scheduling for ESP32-C5"
    else
        echo "Using the reference E31 profile with compact SHA"
    fi
    RUSTC_BOOTSTRAP=1 cargo --config 'target.riscv32imac-unknown-none-elf.rustflags=["-Ctarget-cpu=sifive-e31","--cfg","sha2_backend_soft=\"compact\""]' rustc --locked --release --lib -Zbuild-std=core \
        --target riscv32imac-unknown-none-elf -- "$@"
)
fi
idf.py -C examples/atelier -B "$out/idf-$engine-${1:-A}" -D ATELIER_ENGINE="$engine" -D SDKCONFIG="$out/sdkconfig-$engine-${1:-A}" \
    -D IDF_TARGET=esp32c5 -D STATION_RGB="${STATION_RGB:-OFF}" build
