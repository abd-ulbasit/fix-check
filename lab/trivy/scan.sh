#!/bin/bash
# containerd-shim-runc-v2 out of two k3s images (linux/amd64), then scan it with the newest Trivy
L=.lab; mkdir -p $L/k3s $L/pdl
for t in v1.35.12-k3s1 v1.37.4-k3s1; do r=rancher/k3s
  T=$(curl -s --retry 5 "https://auth.docker.io/token?service=registry.docker.io&scope=repository:$r:pull" | jq -r .token)
  A="Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"
  dg=$(curl -s -H "Authorization: Bearer $T" -H "$A" https://registry-1.docker.io/v2/$r/manifests/$t | jq -r '.manifests[]|select(.platform.architecture=="amd64" and .platform.os=="linux")|.digest' | head -1)
  mkdir -p $L/k3s/$t; echo "$r:$t $dg" > $L/k3s/$t.source
  for l in $(curl -s -H "Authorization: Bearer $T" -H "$A" https://registry-1.docker.io/v2/$r/manifests/$dg | jq -r '.layers[].digest'); do
    for i in $(seq 1 20); do curl -sfL -C - -H "Authorization: Bearer $T" -o $L/pdl/k3s-$t.tgz https://registry-1.docker.io/v2/$r/blobs/$l && break; sleep 2; done
    tar -xzf $L/pdl/k3s-$t.tgz -C $L/k3s/$t bin/containerd-shim-runc-v2 2>/dev/null; rm -f $L/pdl/k3s-$t.tgz
    [ -f $L/k3s/$t/bin/containerd-shim-runc-v2 ] && break; done
  ls -la $L/k3s/$t/bin; done
$L/trivy77/trivy --cache-dir $L/trivycache image --download-db-only 2>&1 | tail -1
for t in v1.35.12-k3s1 v1.37.4-k3s1; do $L/trivy77/trivy --cache-dir $L/trivycache rootfs --scanners vuln --format json -o $L/k3s/$t.trivy77.json $L/k3s/$t 2>$L/k3s/$t.err; done; echo done
