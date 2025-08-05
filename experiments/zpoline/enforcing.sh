#!/bin/bash

set -e

if [ "$#" -ne 1 ]; then
    echo "ERROR: Missing BRANCH argument (valid branches are: master, int3-syscalls-bitmap-enforce, sud-syscalls-bitmap-enforce, and zpoline-syscalls-bitmap-enforce)"
    exit 1
fi

ZPOLINE_PATH=../../third_party/zpoline

echo -e "[*] Checkout $1 branch"
git -C ${ZPOLINE_PATH} switch $1

echo -e '\n[*] Build zpoline libraries'
make clean  -C ${ZPOLINE_PATH}
make clean -C ${ZPOLINE_PATH}/apps/basic
make -C ${ZPOLINE_PATH}
make -C ${ZPOLINE_PATH}/apps/basic

echo -e '\n[*] Run benchmark binary with int3/sud/zpoline tracing'
LIBZPHOOK=${ZPOLINE_PATH}/apps/basic/libzphook_basic.so LD_PRELOAD=${ZPOLINE_PATH}/libzpoline.so ../../benchmark/benchmark 1000000
