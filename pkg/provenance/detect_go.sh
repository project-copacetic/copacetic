#!/bin/sh
OUTPUT=$1
GO_BIN=$2

# Process the bounded argument batches supplied by find -exec ... {} +.
# Each filename remains a separate argument, without word splitting or glob expansion.
HELPER=${OUTPUT%/*}/process.sh
cat > "$HELPER" << 'ENDHELPER'
#!/bin/sh
OUTPUT="$1"
GO_BIN="$2"
shift 2
# Plain go version reports recognized files on stdout, diagnostics on stderr.
# Only use this as a filter: never take a path from its text output. If a
# batch fails, inspect every original argument individually as before.
filtered=false
if [ "$#" -gt 1 ] && versions=$("$GO_BIN" version "$@" 2>/dev/null); then
    filtered=true
fi
for bin in "$@"; do
    if [ "$filtered" = true ]; then
        case "$versions" in
            *"$bin: "*) ;;
            *) continue ;;
        esac
    fi
    if [ -n "$bin" ] && [ -f "$bin" ]; then
        realpath="${bin#/target}"
        # The target mount is immutable; collect metadata only after inspection succeeds.
        printf '=== BINARY: %s ===\n' "$realpath" >> "$OUTPUT"
        if ! "$GO_BIN" version -m "$bin" >> "$OUTPUT" 2>&1; then
            printf 'NOT_GO_BINARY\n\n' >> "$OUTPUT"
            continue
        fi
        if fileinfo=$(stat -c '%a %u:%g' "$bin" 2>/dev/null); then
            filemode=${fileinfo%% *}
            fileowner=${fileinfo#* }
        else
            filemode=$(stat -f '%Lp' "$bin" 2>/dev/null || echo "755")
            fileowner="0:0"
        fi
        printf '=== FILEMODE: %s ===\n' "$filemode" >> "$OUTPUT"
        printf '=== FILEOWNER: %s ===\n' "$fileowner" >> "$OUTPUT"
        echo "" >> "$OUTPUT"
    fi
done
ENDHELPER
chmod +x "$HELPER"

# Check root directory first (common for distroless single-binary containers).
# Shell glob expansion handles filenames with spaces correctly.
for f in /target/*; do
    if [ -f "$f" ]; then
        "$HELPER" "$OUTPUT" "$GO_BIN" "$f"
    fi
done

# Find executables in common binary locations.
for dir in /target/usr/local/bin /target/usr/bin /target/bin /target/sbin /target/usr/sbin /target/app /target/opt /target/go/bin /target/usr/share; do
    if [ -d "$dir" ]; then
        find "$dir" -type f \( -perm -0100 -o -perm -0010 -o -perm -0001 \) \
            -exec "$HELPER" "$OUTPUT" "$GO_BIN" {} + 2>/dev/null || exit 1
    fi
done

# Ensure file exists even if no binaries found
touch "$OUTPUT"
