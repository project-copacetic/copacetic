#!/bin/sh

# Remove /var/lib/dpkg/status.d records that an in-image package upgrade made
# stale. apt only updates /var/lib/dpkg/status, so images that keep a copy of
# their inventory in status.d (for example Docker Hardened Images) would
# otherwise report both the old and the new version of an upgraded package.
#
# This only runs for images that upgrade packages with their own dpkg tools.
#
# A status.d record (named "<package>" or "<package>:<architecture>") is removed
# when /var/lib/dpkg/status lists the same package for the same architecture as
# installed ("ok installed" only; config-files, half-installed and the like are
# ignored) and none of those entries has the record's version. A record without
# an Architecture field takes the architecture from its "<package>:<arch>" file
# name. Its ".md5sums" file is
# removed with it. Everything else is left alone: packages that status does not
# list, records whose file name or contents do not look like a plain Debian
# package record, and records that are still current.

set -eu

DPKG_LIB=${DPKG_LIB:-/var/lib/dpkg}
STATUS_FILE="$DPKG_LIB/status"
STATUSD_DIR="$DPKG_LIB/status.d"

if [ ! -f "$STATUS_FILE" ] || [ ! -d "$STATUSD_DIR" ]; then
    exit 0
fi

NL='
'

# Prints one "<package> <architecture> <version>" line per control paragraph on
# stdin. A missing architecture is printed as "-". With "installed" as the first
# argument, only paragraphs whose Status ends in "ok installed" are listed, so
# removed, config-files-only or half-installed packages never count.
list_package_versions() {
    only_installed=${1:-}
    pkg=
    arch=-
    ver=
    st=
    while IFS= read -r line || [ -n "$line" ]; do
        line=${line%"$(printf '\r')"}
        case "$line" in
            "Package: "*) pkg=${line#Package: } ;;
            "Architecture: "*) arch=${line#Architecture: } ;;
            "Version: "*) ver=${line#Version: } ;;
            "Status: "*) st=${line#Status: } ;;
            "")
                if [ -n "$pkg" ] && [ -n "$ver" ] && status_ok "$st"; then
                    printf '%s %s %s\n' "$pkg" "$arch" "$ver"
                fi
                pkg=
                arch=-
                ver=
                st=
                ;;
        esac
    done
    if [ -n "$pkg" ] && [ -n "$ver" ] && status_ok "$st"; then
        printf '%s %s %s\n' "$pkg" "$arch" "$ver"
    fi
}

status_ok() {
    [ "$only_installed" != installed ] && return 0
    case "$1" in
        *" ok installed") return 0 ;;
    esac
    return 1
}

# Accepts only "<package>" or "<package>:<architecture>" made of the characters
# Debian allows in package names and architectures. Anything else is skipped
# instead of being interpreted.
is_plain_record_name() {
    case "$1" in
        '' | [!a-z0-9]* | *[!a-z0-9+.:-]* | *:*:* | *: | :*) return 1 ;;
    esac
    return 0
}

installed=$(list_package_versions installed < "$STATUS_FILE")
# "<package> <version>" view of the same inventory, for records without an
# Architecture field.
installed_unqualified=$(printf '%s\n' "$installed" | while IFS=' ' read -r p _ v; do
    [ -n "$p" ] && printf '%s %s\n' "$p" "$v"
done)

for record in "$STATUSD_DIR"/*; do
    if [ ! -f "$record" ] || [ -L "$record" ]; then
        continue
    fi
    name=${record##*/}
    case "$name" in
        *.md5sums) continue ;;
    esac
    if ! is_plain_record_name "$name"; then
        continue
    fi

    entry=$(list_package_versions < "$record")
    # Skip anything that is not exactly one package paragraph.
    case "$entry" in
        '' | *"$NL"*) continue ;;
    esac
    pkg=${entry%% *}
    rest=${entry#* }
    arch=${rest%% *}
    ver=${rest#* }

    # No Architecture field: a "<package>:<arch>" file name carries it.
    if [ "$arch" = "-" ]; then
        case "$name" in
            *:*) arch=${name#*:} ;;
        esac
    fi

    # The record must describe the package its file name says it does.
    if [ "$pkg" != "${name%%:*}" ]; then
        continue
    fi

    if [ "$arch" = "-" ]; then
        case "$NL$installed_unqualified$NL" in
            *"$NL$pkg $ver$NL"*) continue ;; # status.d record is current
            *"$NL$pkg "*) ;;                 # status lists another version
            *) continue ;;                   # status does not know the package
        esac
    else
        case "$NL$installed$NL" in
            *"$NL$pkg $arch $ver$NL"*) continue ;; # status.d record is current
            *"$NL$pkg $arch "*) ;;                 # same architecture, other version
            *) continue ;;                         # status does not list this architecture
        esac
    fi

    echo "Removing stale $record ($pkg $arch $ver)"
    rm -f -- "$record" "$record.md5sums"
done
