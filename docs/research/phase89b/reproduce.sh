#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
(cd "$here" && sha256sum -c SHA256SUMS)
work=$(mktemp -d); echo "Scratch: $work"
cp "$here"/{exchange.py,verify_gate.py,enrollment.json} "$work/"
unzip -q "$here/parent80.zip" -d "$work"
cd "$work/phase80"; sha256sum -c SHA256SUMS
cp -r "$here/fixture/v3" parent/; cp "$here/fixture/"{pins.hpp,admission.cpp} parent/
cp "$here/"{gate.cpp,qualify_gate.cpp} .
g++ -std=c++20 -O2 qualify_gate.cpp -lcrypto -ljson-c -lsqlite3 -pthread -o qualify_gate
./qualify_gate "$(python -c 'import json; print(json.load(open("../enrollment.json"))["library_pin"])')" "$(readlink -f $(which python))"
cd "$work"; python verify_gate.py
