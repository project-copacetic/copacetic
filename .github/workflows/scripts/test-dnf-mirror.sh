#!/usr/bin/env bash
# Use the singlearch job's host-networked builder and disposable loopback registry.
set -euo pipefail
registry=${COPA_TEST_ALMALINUX94_IMAGE%%/*}
[[ $registry =~ ^127\.0\.0\.1:[0-9]+$ ]] || { echo 'Expected the singlearch loopback registry' >&2; exit 1; }
image=$registry/copa-dnf-mirror
api=http://$registry/v2/copa-dnf-mirror
work=$(mktemp -d)
trap 'docker image rm "$image:first" "$image:second" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT

# Force external DNF, with no cached packages or usable repository unless Copa
# follows the symlink and substitutes the URL in the tooling image.
docker buildx build --builder "$COPA_TEST_BUILDX_BUILDER" --platform linux/amd64 \
    --provenance=false --sbom=false --push --tag "$image:original" \
    --build-arg "BASE=$COPA_TEST_ALMALINUX94_IMAGE" - <<'EOF'
ARG BASE
FROM ${BASE}
RUN rm -f /usr/bin/dnf /usr/bin/yum /usr/bin/microdnf /usr/bin/tdnf && \
    rm -rf /etc/yum.repos.d/* /var/cache/dnf/* && \
    printf '%s\n' '[fixture]' 'name=BaseOS' 'baseurl=https://repo.invalid/almalinux/9/BaseOS/$basearch/os/' \
        'enabled=1' 'gpgcheck=1' > /etc/vendor.repo && \
    ln -s ../vendor.repo /etc/yum.repos.d/baseos.repo && \
    sha256sum /etc/vendor.repo > /original-repo.sha256 && \
    rpm -q tzdata ca-certificates > /original-versions
EOF

layers() {
    curl -fsS -H 'Accept: application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json' \
        "$api/manifests/$1" | jq -ce '[.layers[].digest]'
}
base_layers=$(layers original)

# A failed installroot solve must not be mistaken for a missing updates marker.
if ./copa patch -a "$COPA_BUILDKIT_ADDR" -i "$image:original" -t failed --push --progress plain \
    --repo-mirror repo.invalid=http://127.0.0.1:1 2>&1 | tee "$work/mirror-error.log"; then
    echo 'Expected DNF to fail on an unavailable mirror' >&2
    exit 1
fi
grep -F '127.0.0.1:1/almalinux' "$work/mirror-error.log"

patch() {
    local from=$1 to=$2 pkg=$3 fixed=$4
    shift 4
    jq -n --arg pkg "$pkg" --arg fixed "$fixed" '{apiVersion:"v1alpha1",
        metadata:{os:{type:"almalinux",version:"9.4"},config:{arch:"amd64"}},
        updates:[{name:$pkg,fixedVersion:$fixed}]}' > "$work/report.json"
    ./copa patch -a "$COPA_BUILDKIT_ADDR" -i "$image:$from" -t "$to" --push --progress plain \
        -s native -r "$work/report.json" --repo-mirror repo.invalid=https://repo.almalinux.org

    # Check the merged filesystem, including that the prior update survives.
    docker run --rm --pull=always --network none "$image:$to" sh -ec '
        test "$(readlink /etc/yum.repos.d/baseos.repo)" = ../vendor.repo
        sha256sum -c /original-repo.sha256
        test -s /original-versions
        for package do
            installed=$(rpm -q "$package")
            echo "$installed"
            if grep -Fxq "$installed" /original-versions; then echo "Not upgraded: $installed" >&2; exit 1; fi
        done' sh "$pkg" "$@"

    # Both exports must contain the original layers plus one clean patch layer.
    layers "$to" > "$work/layers.json"
    jq -e --argjson base "$base_layers" '.[0:-1] == $base' "$work/layers.json"
    curl -fsS "$api/blobs/$(jq -er '.[-1]' "$work/layers.json")" -o "$work/patch.tar"
    tar -tf "$work/patch.tar" > "$work/paths"
    if grep -E '^(\./)?(etc/(\.wh\.)?(yum\.repos\.d/|vendor\.repo)|copa-repos/|tmp/(rootfs/|copa-rpm-manifest|updates_applied\.txt))' "$work/paths"; then
        echo 'Repository configuration or tooling leaked into the patch layer' >&2
        exit 1
    fi
}

patch original first tzdata 2025a
patch first second ca-certificates 2025 tzdata
