#!/bin/sh

# Stands in for update-ca-certificates while dpkg runs maintainer scripts
# chrootless against DPKG_ROOT. The ca-certificates postinst calls the command by
# name, but the tooling image does not ship it and, if it did, it would rebuild
# the tooling image's bundle rather than the target's. Run the copy from the
# package just unpacked into the target against the target root instead.
#
# Distroless targets ship only /etc/ssl/certs/ca-certificates.crt, without
# /etc/ca-certificates.conf or per-certificate symlinks. For those, rebuild just
# the bundle from the certificates in the target, using the configuration the
# postinst generated, so the target layout is unchanged and no tooling such as
# openssl is needed.

set -eu

DPKG_ROOT=${DPKG_ROOT:?DPKG_ROOT must be set}
target_tool="$DPKG_ROOT/usr/sbin/update-ca-certificates"
target_conf="$DPKG_ROOT/etc/ca-certificates.conf"
target_bundle="$DPKG_ROOT/etc/ssl/certs/ca-certificates.crt"
postinst_conf=${POSTINST_CA_CERTIFICATES_CONF:-/etc/ca-certificates.conf}

if [ ! -x "$target_tool" ]; then
    echo "update-ca-certificates is not present in the target root: $target_tool" >&2
    exit 127
fi

if [ -s "$target_conf" ] || [ ! -f "$target_bundle" ] || [ ! -s "$postinst_conf" ]; then
    exec "$target_tool" --sysroot "$DPKG_ROOT" "$@"
fi

root_real=$(readlink -f "$DPKG_ROOT")
bundle_real=$(readlink -f "$target_bundle")
case "$bundle_real" in
    "$root_real"/*) ;;
    *) echo "certificate bundle escapes the mounted root: $target_bundle" >&2; exit 1 ;;
esac

# Prints a certificate file, adding the trailing newline update-ca-certificates
# guarantees between certificates.
append_certificate() {
    cat "$1"
    if [ -s "$1" ] && [ -n "$(tail -c 1 "$1")" ]; then
        printf '\n'
    fi
}

scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

certs_dir="$DPKG_ROOT/usr/share/ca-certificates"
local_certs_dir="$DPKG_ROOT/usr/local/share/ca-certificates"
new_bundle="$scratch/ca-certificates.crt"
: > "$new_bundle"

sed -e '/^$/d' -e '/^#/d' -e '/^!/d' "$postinst_conf" > "$scratch/enabled"
while IFS= read -r crt; do
    if [ ! -f "$certs_dir/$crt" ]; then
        echo "W: $certs_dir/$crt not found, but listed in $postinst_conf." >&2
        continue
    fi
    append_certificate "$certs_dir/$crt" >> "$new_bundle"
done < "$scratch/enabled"
if [ -d "$local_certs_dir" ]; then
    find -L "$local_certs_dir" -type f -name '*.crt' | sort > "$scratch/local"
    while IFS= read -r crt; do
        append_certificate "$crt" >> "$new_bundle"
    done < "$scratch/local"
fi

if [ ! -s "$new_bundle" ]; then
    echo "refusing to replace $target_bundle with an empty certificate bundle" >&2
    exit 1
fi

mode=$(stat -c %a "$bundle_real" 2>/dev/null || stat -f %Lp "$bundle_real")
rm -f "$bundle_real"
cp "$new_bundle" "$bundle_real"
chmod "$mode" "$bundle_real"
echo "Rebuilt $target_bundle from $certs_dir"
