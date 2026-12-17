#!/bin/sh
# Run in /etc/apt on the temporary working state. Match only repository
# authorities, never a substring of a hostname, path, option or signing key.
set -eu

for file in sources.list sources.list.d/*.list sources.list.d/*.sources; do
    [ -f "$file" ] || continue
    tmp=$(mktemp "$file.XXXXXX")
    cp -p "$file" "$tmp"
    LC_ALL=C awk '
        BEGIN {
            n = split(ENVIRON["COPA_APT_MIRRORS"], rules, "\n")
            for (i = 1; i <= n; i++) {
                split(rules[i], pair, "=")
                sub(/\/+$/, "", pair[2])
                mirrors[tolower(pair[1])] = pair[2]
            }
            deb822 = ARGV[1] ~ /\.sources$/
        }
        # One-line entries have one URI; deb822 fields can list several.
        function rewrite(text, multiple,    result, token, host) {
            while (match(text, /^[ \t]*[^ \t\r#]+/)) {
                token = substr(text, 1, RLENGTH)
                text = substr(text, RLENGTH + 1)
                match(token, /^[ \t]*/)
                result = result substr(token, 1, RLENGTH)
                token = substr(token, RLENGTH + 1)
                if (match(tolower(token), /^https?:\/\/[^\/?#]+/)) {
                    host = tolower(substr(token, 1, RLENGTH))
                    sub(/^https?:\/\//, "", host)
                    if (host in mirrors)
                        token = mirrors[host] substr(token, RLENGTH + 1)
                }
                result = result token
                if (!multiple) break
            }
            return result text
        }
        /^[ \t]*#/ { print; next }
        deb822 {
            if (!/^[ \t]/) uris = tolower($0) ~ /^uris:/
            if (uris) {
                prefix = /^[ \t]/ ? 0 : 5
                $0 = substr($0, 1, prefix) rewrite(substr($0, prefix + 1), 1)
            }
            print; next
        }
        match($0, /^[ \t]*deb(-src)?[ \t]+(\[[^]]*\][ \t]+)?/) {
            $0 = substr($0, 1, RLENGTH) rewrite(substr($0, RLENGTH + 1), 0)
        }
        { print }
    ' "$file" > "$tmp"
    mv -f "$tmp" "$file"
done
