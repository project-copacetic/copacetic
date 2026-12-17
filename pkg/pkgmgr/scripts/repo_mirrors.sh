#!/bin/sh
# Run relative to a working root, never the exported image. In particular,
# minimal RPM images may not have awk or sed before the first package fetch.
set -eu
export LC_ALL=C

case "$COPA_REPO_FORMAT" in
    apt) set -- etc/apt/sources.list etc/apt/sources.list.d/*.list etc/apt/sources.list.d/*.sources ;;
    rpm) set -- etc/yum.repos.d/*.repo etc/dnf/repos.d/*.repo etc/tdnf/repos.d/*.repo \
                usr/share/dnf5/repos.d/*.repo etc/zypp/repos.d/*.repo ;;
    apk) set -- etc/apk/repositories etc/apk/repositories.d/*.list lib/apk/repositories.d/*.list ;;
    pacman) set -- etc/pacman.conf etc/pacman.d/*mirrorlist etc/pacman.d/*.conf ;;
    *) exit 1 ;;
esac
set -f

# Some BusyBox builds do not implement character classes in tr.
lower() {
    printf %s "$1" | tr ABCDEFGHIJKLMNOPQRSTUVWXYZ abcdefghijklmnopqrstuvwxyz
}

# Match an exact authority once. Preserve paths, queries and literal variables
# such as $releasever and $basearch without evaluating any repository text.
mirror_url() {
    case "$url" in
        [Hh][Tt][Tt][Pp]://*|[Hh][Tt][Tt][Pp][Ss]://*) ;;
        *) return ;;
    esac
    tail=${url#*://}
    host=${tail%%[/?#]*}
    path=${tail#"$host"}
    case "$host" in *[A-Z]*) host=$(lower "$host") ;; esac
    for rule in $COPA_REPO_MIRRORS; do
        if [ "$host" = "${rule%%=*}" ]; then
            url=${rule#*=}$path
            changed=true
            return
        fi
    done
}

# Select just the URI value(s) in each syntax. Do not rewrite comments,
# signing keys, proxies, or unrelated configuration fields.
rewrite_line() {
    body=${line#"${line%%[![:space:]]*}"}
    case "$body" in ''|'#'*|';'*) return ;; esac
    multiple=false
    case "$COPA_REPO_FORMAT:$file" in
        apt:*.sources)
            if [ "$body" != "$line" ]; then
                [ "$continuation" = true ] || return 0
                rest=$body
            else
                continuation=false
                case "$body" in [Uu][Rr][Ii][Ss]:*) rest=${body#*:} ;; *) return ;; esac
                continuation=true
            fi
            multiple=true ;;
        apt:*)
            case "$body" in deb[[:space:]]*|deb-src[[:space:]]*) rest=${body#*[[:space:]]} ;; *) return ;; esac
            rest=${rest#"${rest%%[![:space:]]*}"}
            case "$rest" in '['*']'*) rest=${rest#*]} ;; esac ;;
        apk:*)
            rest=$body
            while true; do
                case "$rest" in
                    # APK v3 can define a shared mirror URL with a set directive.
                    set[[:space:]]*=*) rest=${rest#*=}; break ;;
                    @*[[:space:]]*|v[23][[:space:]]*|ndx[[:space:]]*) rest=${rest#*[[:space:]]} ;;
                    *) break ;;
                esac
                rest=${rest#"${rest%%[![:space:]]*}"}
            done ;;
        rpm:*|pacman:*)
            case "$body" in
                [Hh][Tt][Tt][Pp]://*|[Hh][Tt][Tt][Pp][Ss]://*)
                    [ "$continuation" = true ] && [ "$body" != "$line" ] || return 0
                    rest=$body ;;
                *=*)
                    continuation=false
                    key=${body%%=*}
                    key=${key%%[[:space:]]*}
                    case "$key" in *[A-Z]*) key=$(lower "$key") ;; esac
                    case "$COPA_REPO_FORMAT:$key" in
                        rpm:baseurl) continuation=true ;;
                        rpm:mirrorlist|rpm:metalink|pacman:server|pacman:cacheserver) ;;
                        *) return ;;
                    esac
                    rest=${body#*=} ;;
                *) continuation=false; return ;;
            esac
            multiple=$continuation ;;
    esac
    result=${line%"$rest"}
    while [ -n "$rest" ]; do
        space=${rest%%[![:space:]]*}
        result=$result$space
        rest=${rest#"$space"}
        case "$rest" in ''|'#'*|';'*) break ;; esac
        url=${rest%%[[:space:]]*}
        if [ "$COPA_REPO_FORMAT" = rpm ] && [ "$multiple" = true ]; then
            case "$rest" in ,*) result=$result,; rest=${rest#,}; continue ;; esac
            url=${url%%,*}
        fi
        rest=${rest#"$url"}
        mirror_url
        result=$result$url
        [ "$multiple" = true ] || break
    done
    line=$result$rest
}

for file do
    [ -f "$file" ] || continue
    tmp=$(mktemp "$file.XXXXXX")
    cp -p "$file" "$tmp"
    changed=false
    continuation=false
    while IFS= read -r line || [ -n "$line" ]; do
        rewrite_line
        printf '%s\n' "$line"
    done < "$file" > "$tmp"
    if [ "$changed" = true ]; then mv -f "$tmp" "$file"; else rm -f "$tmp"; fi
done
