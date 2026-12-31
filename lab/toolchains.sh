#!/bin/bash
# toolchains.sh [VERSION ...]: old Go versions into .lab/tc, where the tests and lab/eksd look for them. For linux/amd64: on
# other systems build them from source. The checksums are the ones that go.dev publishes.
set -euo pipefail
R=$(cd "$(dirname "$0")/.." && pwd); mkdir -p "$R/.lab/tc"
get() {
  local v=$1 sum=$2 d="$R/.lab/tc/go$1"
  [ -x "$d/bin/go" ] && return
  curl -sSfL --retry 5 -o "$d.tar.gz" "https://dl.google.com/go/go$v.linux-amd64.tar.gz"
  echo "$sum  $d.tar.gz" | sha256sum -c -
  mkdir -p "$d" && tar -xzf "$d.tar.gz" -C "$d" --strip-components=1 && rm "$d.tar.gz"
}
while read -r v sum; do
  if [ $# -eq 0 ] || [[ " $* " == *" $v "* ]]; then get "$v" "$sum"; fi
done < "$R/lab/toolchains.tsv"
