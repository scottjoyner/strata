#!/usr/bin/env bash
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd)
(cd "$here" && sha256sum -c SHA256SUMS)
work=$(mktemp -d)
printf 'Scratch directory: %s\n' "$work"
unzip -q "$here/phase80_unified_native_sdk.zip" -d "$work"
cd "$work/phase80"
sha256sum -c SHA256SUMS
runtime=$(readlink -f "$(command -v python)")
printf '%s  %s\n' 17b78e0a93175e86f9ac03141924fd7a7f0c0c52e66b34bfa0de20ffef989df1 "$runtime" | sha256sum -c -
cp "$here/adapter.cpp" "$here/verify_adapter.py" .
g++ -std=c++20 -O2 -c sdk.cpp -o sdk.o
ar rcs libmn_sdk.a sdk.o
g++ -std=c++20 -O2 qualify.cpp libmn_sdk.a -lcrypto -ljson-c -lsqlite3 -pthread -o qualify
./qualify "$runtime" | tee test.log
python verify.py
g++ -std=c++20 -O2 adapter.cpp libmn_sdk.a -lcrypto -ljson-c -lsqlite3 -pthread -o adapter_test
./adapter_test "$runtime"
python verify_adapter.py
