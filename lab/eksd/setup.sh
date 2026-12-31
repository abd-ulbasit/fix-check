#!/bin/bash
# setup.sh programs [GROUP ...] | patches | osv | kubernetes
# Fetches the inputs of the measurement into .lab. All of it is public. Programs are only read, never run.
set -euo pipefail
H=$(cd "$(dirname "$0")" && pwd); L=$(cd "$H/../.." && pwd)/.lab; mkdir -p "$L"
fetch() { curl -sSfL --retry 5 --retry-all-errors --max-time 900 "$@"; }

# image REPO:TAG@DIGEST DIR: unpack the layers of one image of the public ECR registry
image() {
  local repo=${1%%:*} digest=${1##*@} dir=$2 token l
  token=$(fetch "https://public.ecr.aws/token/?scope=repository:$repo:pull" | jq -r .token)
  fetch -H "Authorization: Bearer $token" -H "Accept: application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json" \
    "https://public.ecr.aws/v2/$repo/manifests/$digest" > "$dir.json"
  echo "${digest#sha256:}  $dir.json" | sha256sum -c --quiet -
  for l in $(jq -r '.layers[]|select(.size>400000)|.digest' "$dir.json"); do
    fetch -H "Authorization: Bearer $token" -o "$dir.layer" "https://public.ecr.aws/v2/$repo/blobs/$l"
    echo "${l#sha256:}  $dir.layer" | sha256sum -c --quiet -
    tar -xf "$dir.layer" -C "$dir" --no-same-owner --no-same-permissions 2>/dev/null || true # links and devices do not matter
  done
}

programs() {
  local g src tmp file sum found
  tail -n +2 "$H/programs.tsv" | cut -f1,4 | sort -u | while IFS=$'\t' read -r g src; do
    if [ $# -gt 0 ] && [[ " $* " != *" $g "* ]]; then continue; fi
    tmp=$(mktemp -d); mkdir -p "$L/prog/$g" "$tmp/x"
    case $src in
      image:*) image "${src#image:}" "$tmp/x" ;;
      *.tar.gz) fetch -o "$tmp/a.tar.gz" "$src"; tar -xzf "$tmp/a.tar.gz" -C "$tmp/x" ;;
      *) fetch -o "$tmp/x/$(basename "$src")" "$src" ;;
    esac
    chmod -R u+rwX "$tmp/x"
    awk -F'\t' -v g="$g" '$1==g{print $2"\t"$3}' "$H/programs.tsv" | while IFS=$'\t' read -r file sum; do
      found=$(find "$tmp/x" -type f -name "$file" -exec sha256sum {} + | awk -v s="$sum" '$1==s{print $2; exit}')
      [ -n "$found" ] || { echo "$g/$file: not found with checksum $sum" >&2; exit 1; }
      cp "$found" "$L/prog/$g/$file"
    done
    rm -rf "$tmp"; echo "$g ready"
  done
}

# osv: the entry of every CVE in the tables, from the Go vulnerability database
osv() {
  mkdir -p "$L/osv"; fetch -o "$L/osv/index.json" https://vuln.go.dev/index/vulns.json
  cut -f4 "$H/claims.tsv" "$H/claims2.tsv" | grep '^CVE' | sort -u | while read -r c; do
    jq -r --arg c "$c" '.[]|select((.aliases//[])|index($c))|.id' "$L/osv/index.json"
  done | sort -u | while read -r id; do fetch -o "$L/osv/$id.json" "https://vuln.go.dev/ID/$id.json"; done
}

# patches: every upstream commit that is used as a fix or as a context. Needs gh with any login (GITHUB_TOKEN is enough)
patches() {
  python3 -I "$H/fetch_patches.py"
  gh api -H 'Accept: application/vnd.github.diff' repos/kubernetes/kubernetes/commits/6622b002f70a > "$L/patches/k8s-6622b002f70a.patch"
}

# kubernetes: the official source for the two kubelets
kubernetes() {
  local v
  for v in 1.27.16:src 1.27.14:src14; do
    mkdir -p "$L/k8s/${v#*:}"
    fetch "https://codeload.github.com/kubernetes/kubernetes/tar.gz/refs/tags/v${v%:*}" | tar -xz -C "$L/k8s/${v#*:}" --strip-components=1
  done
}

"$@"
