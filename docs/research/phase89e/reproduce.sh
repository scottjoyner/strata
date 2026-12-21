#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
sha256sum -c SHA256SUMS
root=$(mktemp -d)
cp profile.hpp instrument.py qualify.cpp verify.py "$root/"
unzip -q parent89d.zip -d "$root/parent"
parent=$(find "$root/parent" -name parent89b.zip -printf '%h\\n')
test -n "$parent"
(cd "$parent" && sha256sum -c SHA256SUMS)
unzip -q "$parent/parent89b.zip" -d "$root/older"
mkdir "$root/work"
unzip -q "$root/older/delivery/parent80.zip" -d "$root/work"
(cd "$root/work/phase80" && sha256sum -c SHA256SUMS)
cp "$root/older/delivery/exchange.py" "$root/work/"
cp "$parent/enrollment.json" "$root/work/"
cp -r "$parent/fixture/v4" "$root/work/phase80/parent/"
cp "$parent/fixture/"{admission.cpp,pins.hpp} "$root/work/phase80/parent/"
cp "$parent/gate.cpp" "$root/work/phase80/"
cd "$root/work/phase80"
cp "$root/"{profile.hpp,qualify.cpp} .
python "$root/instrument.py" gate.cpp
python - <<'PY'
import shutil,pathlib
p=pathlib.Path('.'); files=['graph.py','run.py','test_graph.py','trace_adapter.py']
for mask in (0,1,7,15):
 d=p/f'case{mask}';shutil.copytree(p/'parent/v4',d)
 for i,f in enumerate(files):
  if mask&(1<<i):
   with (d/'inputs'/f).open('a') as out:out.write('\\ndef new_sha256():\\n    return 1\\n')
shutil.copytree('case0','context-drift-case')
with open('context-drift-case/worker.py','a') as f:f.write('\\n# context drift\\n')
PY
g++ -std=c++20 -O2 qualify.cpp -lcrypto -ljson-c -lsqlite3 -pthread -o qualify_e
pin=$(python -c 'import json;print(json.load(open("../enrollment.json"))["library_pin"])')
./qualify_e "$pin" "$(python -c 'import pathlib,sys;print(pathlib.Path(sys.executable).resolve())')"
cd "$root"; python verify.py; echo "Scratch: $root"
