#!/bin/sh
# Isolate cwd, variables and shell options from the package manager.
set -e
(
set -u
exec 3>"$4"
cd "$1"
kind=$2 rules=$3 matched=' '
export LC_ALL=C
case "$kind" in
    apt) set -- etc/apt/sources.list etc/apt/sources.list.d/*.list etc/apt/sources.list.d/*.sources ;;
    rpm) set -- etc/yum.repos.d/*.repo etc/dnf/repos.d/*.repo etc/tdnf/repos.d/*.repo \
                usr/share/dnf5/repos.d/*.repo etc/zypp/repos.d/*.repo ;;
    apk) set -- etc/apk/repositories etc/apk/repositories.d/*.list lib/apk/repositories.d/*.list ;;
    pacman) set -- etc/pacman.conf etc/pacman.d/*mirrorlist etc/pacman.d/*.conf ;;
    *) exit 1 ;;
esac
set -f

# BusyBox tr does not always support character classes.
lower() { printf %s "$1" | tr ABCDEFGHIJKLMNOPQRSTUVWXYZ abcdefghijklmnopqrstuvwxyz; }

rewrite() {
    text=${line#"${line%%[![:space:]]*}"}
    case "$text" in ''|'#'*|';'*) return ;; esac
    key=${text%%[:=[:space:]]*}
    # Only deb822 URIs and RPM baseurl accept continuation lines.
    case "$format:$text" in
        sources:*)
            if [ "$text" = "$line" ]; then
                case "$text" in [Uu][Rr][Ii][Ss]:*) text=${text#*:}; list=true ;; *) list=false ;; esac
            fi
            [ "$list" = true ] || return 0 ;;
        apt:deb[[:space:]]*|apt:deb-src[[:space:]]*)
            text=${text#*[[:space:]]}
            text=${text#"${text%%[![:space:]]*}"}
            case "$text" in '['*']'*) text=${text#*]} ;; esac ;;
        apk:*)
            while true; do
                case "$text" in
                    set[[:space:]]*=*) text=${text#*=}; break ;;
                    @*[[:space:]]*|v[23][[:space:]]*|ndx[[:space:]]*) text=${text#*[[:space:]]} ;;
                    *) break ;;
                esac
                text=${text#"${text%%[![:space:]]*}"}
            done ;;
        # A list entry may start with a literal URI or an unexpanded RPM variable.
        rpm:"$key"://*|rpm:'$'*) [ "$list" = true ] && [ "$text" != "$line" ] || return 0 ;;
        rpm:*=*|pacman:*=*)
            list=false
            case "$key" in Server|CacheServer) ;; *[A-Z]*) key=$(lower "$key") ;; esac
            case "$format:$key" in
                rpm:baseurl) list=true ;;
                rpm:mirrorlist|rpm:metalink|pacman:Server|pacman:CacheServer|pacman:server|pacman:cacheserver) ;;
                *) return ;;
            esac
            text=${text#*=} ;;
        *) list=false; return ;;
    esac

    # Match each original authority once, keeping separators, paths and variables.
    result=${line%"$text"}
    while [ -n "$text" ]; do
        case "$format:$list" in
            rpm:true) space=${text%%[!,[:space:]]*} ;;
            *) space=${text%%[![:space:]]*} ;;
        esac
        text=${text#"$space"}
        result=$result$space
        case "$text" in ''|'#'*|';'*) break ;; esac
        url=${text%%[[:space:]]*}
        if [ "$format:$list" = rpm:true ]; then url=${url%%,*}; fi
        text=${text#"$url"}
        case "$url" in
            [Hh][Tt][Tt][Pp]://*|[Hh][Tt][Tt][Pp][Ss]://*)
                tail=${url#*://}
                host=${tail%%[/?#]*}
                path=${tail#"$host"}
                case "$host" in *[A-Z]*) host=$(lower "$host") ;; esac
                for rule in $rules; do
                    if [ "$host" = "${rule%%=*}" ]; then
                        # Only report validated hosts, at most once per run.
                        case "$matched" in
                            *" $host "*) ;;
                            *) printf '%s\n' "$host" >&3; matched="$matched$host " ;;
                        esac
                        url=${rule#*=}$path
                        changed=true
                        break
                    fi
                done ;;
        esac
        result=$result$url
        [ "$list" = true ] || break
    done
    line=$result$text
}

for file do
    shift
    if [ -f "$file" ]; then set -- "$@" "$file"; fi
done
[ $# -gt 0 ] || exit 0
# One stat for all files. Only buffer small files with no aliases; keep the
# streaming, copy-and-rename path for links, large files and images without stat.
stats=$(stat -c '%h %s' "$@" 2>/dev/null) || stats=
for file do
    read -r links size || links=0
    format=$kind list=false changed=false
    case "$file" in *.sources) format=sources ;; esac
    if [ "$links" = 1 ] && [ "$size" -le 16384 ] && [ ! -L "$file" ] && [ -w "$file" ]; then
        content=
        while IFS= read -r line || [ -n "$line" ]; do
            rewrite
            content=$content$line'
'
        done < "$file"
        if [ "$changed" = true ]; then printf %s "$content" > "$file"; fi
    else
        tmp=$(mktemp "$file.XXXXXX")
        cp -p "$file" "$tmp"
        while IFS= read -r line || [ -n "$line" ]; do
            rewrite
            printf '%s\n' "$line"
        done < "$file" > "$tmp"
        if [ "$changed" = true ]; then mv -f "$tmp" "$file"; else rm -f "$tmp"; fi
    fi
done <<EOF
$stats
EOF
)
shift 4
exec "$@"
