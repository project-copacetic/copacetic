#!/bin/sh
set -e

inventory=$1

# Reconstruct only the tooling database. Bound argument counts and keep
# each validated, architecture-qualified identity as a separate argument.
set --
while IFS='|' read -r pkg_name installed_version selection extra || [ -n "${pkg_name}${installed_version}${selection}${extra}" ]; do
    if [ -z "$pkg_name" ] || [ -z "$installed_version" ] || [ -z "$selection" ] || [ -n "$extra" ]; then
        echo "invalid installed package record" >&2
        exit 1
    fi
    case "$selection" in
        hold) continue ;;
        install) ;;
        *) echo "invalid package selection: $selection" >&2; exit 1 ;;
    esac
    set -- "$@" "$pkg_name"
    if [ "$#" -eq 128 ]; then
        apt-get -o Acquire::Retries=3 install --reinstall -y -- "$@"
        set --
    fi
done < "$inventory"
if [ "$#" -gt 0 ]; then
    apt-get -o Acquire::Retries=3 install --reinstall -y -- "$@"
fi

apt --fix-broken install -y
dpkg --configure -a
apt-get check
