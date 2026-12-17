#!/bin/sh

# Stands in for update-ca-certificates while dpkg runs maintainer scripts
# chrootless against DPKG_ROOT. The ca-certificates postinst calls the command by
# name, but the tooling image does not ship it and, if it did, it would rebuild
# the tooling image's bundle. The installer stages the APT package next to
# this script, outside the mounted target.
#
# Distroless targets ship only /etc/ssl/certs/ca-certificates.crt, without
# /etc/ca-certificates.conf or per-certificate symlinks. For those, rebuild just
# the bundle from the certificates in the target, using the configuration the
# postinst generated, so the target layout is unchanged and no tooling such as
# openssl is needed.

set -eu

DPKG_ROOT=${DPKG_ROOT:?DPKG_ROOT must be set}
package_tool="${0%/*}/package/usr/sbin/update-ca-certificates"
target_conf="$DPKG_ROOT/etc/ca-certificates.conf"
target_bundle="$DPKG_ROOT/etc/ssl/certs/ca-certificates.crt"
postinst_conf=${POSTINST_CA_CERTIFICATES_CONF:-/etc/ca-certificates.conf}

if [ -s "$target_conf" ] || [ ! -f "$target_bundle" ] || [ ! -s "$postinst_conf" ]; then
    if [ ! -f "$package_tool" ] || [ ! -x "$package_tool" ] || [ -L "$package_tool" ]; then
        echo "missing update-ca-certificates from the downloaded package" >&2
        exit 127
    fi
    # The trigger can call us without --hooksdir. Never run target hooks.
    exec "$package_tool" --sysroot "$DPKG_ROOT" "$@" --hooksdir ""
fi

root_real=$(readlink -f "$DPKG_ROOT")
bundle_real=$(readlink -f "$target_bundle")
case "$bundle_real" in
    "$root_real"/*) ;;
    *) echo "certificate bundle escapes the mounted root: $target_bundle" >&2; exit 1 ;;
esac

# Appends a certificate file to the new bundle, adding the trailing newline
# update-ca-certificates guarantees between certificates. Sources are resolved
# the way the target would see them and must be regular files inside the target
# root, so ".." entries and absolute symlinks cannot pull in the tooling image's
# own files.
append_certificate() {
    cert_real=$(readlink -f "$1" 2>/dev/null || true)
    case "$cert_real" in
        "$root_real"/*) ;;
        *) echo "W: skipping $1: not inside the target root." >&2; return 0 ;;
    esac
    if [ ! -f "$cert_real" ]; then
        echo "W: skipping $1: not a regular file." >&2
        return 0
    fi
    cat "$cert_real" >> "$new_bundle"
    if [ -s "$cert_real" ] && [ -n "$(tail -c 1 "$cert_real")" ]; then
        printf '\n' >> "$new_bundle"
    fi
}

scratch=$(mktemp -d)
bundle_tmp=
trap 'rm -rf "$scratch"; [ -z "$bundle_tmp" ] || rm -f "$bundle_tmp"' EXIT

certs_dir="$DPKG_ROOT/usr/share/ca-certificates"
local_certs_dir="$DPKG_ROOT/usr/local/share/ca-certificates"
new_bundle="$scratch/ca-certificates.crt"
: > "$new_bundle"

sed -e '/^$/d' -e '/^#/d' -e '/^!/d' "$postinst_conf" > "$scratch/enabled"
while IFS= read -r crt; do
    if [ ! -e "$certs_dir/$crt" ]; then
        echo "W: $certs_dir/$crt not found, but listed in $postinst_conf." >&2
        continue
    fi
    append_certificate "$certs_dir/$crt"
done < "$scratch/enabled"
if [ -d "$local_certs_dir" ]; then
    # No -L: symlinks are listed as links and vetted by append_certificate.
    find "$local_certs_dir" \( -type f -o -type l \) -name '*.crt' | sort > "$scratch/local"
    while IFS= read -r crt; do
        append_certificate "$crt"
    done < "$scratch/local"
fi

if [ ! -s "$new_bundle" ]; then
    echo "refusing to replace $target_bundle with an empty certificate bundle" >&2
    exit 1
fi

# Replace the bundle atomically so a failed copy cannot leave it missing.
mode=$(stat -c %a "$bundle_real" 2>/dev/null || stat -f %Lp "$bundle_real")
bundle_tmp=$(mktemp "$(dirname "$bundle_real")/.ca-certificates.crt.XXXXXX")
cp "$new_bundle" "$bundle_tmp"
chmod "$mode" "$bundle_tmp"
mv -f "$bundle_tmp" "$bundle_real"
bundle_tmp=
echo "Rebuilt $target_bundle from $certs_dir"
