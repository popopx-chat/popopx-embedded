#!/bin/sh
# Bilingual documentation parity gate. See docs/DOCS-MAP.md.
set -u

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
en="$root/docs/en"
zhdir="$root/docs/zh-Hans"
map="$root/docs/DOCS-MAP.md"
fail=0
tmp=$(mktemp -d) || exit 1
trap 'rm -rf "$tmp"' EXIT

note() { printf '%s\n' "$*"; }
bad()  { printf 'FAIL: %s\n' "$*"; fail=1; }

[ -d "$en" ] || { note "FAIL: missing $en"; exit 1; }
[ -d "$zhdir" ] || { note "FAIL: missing $zhdir"; exit 1; }
[ -f "$map" ] || { note "FAIL: missing $map"; exit 1; }

(cd "$en" && find . -name '*.md' | LC_ALL=C sort) > "$tmp/en.list"
(cd "$zhdir" && find . -name '*.md' | LC_ALL=C sort) > "$tmp/zh.list"

if ! diff -u "$tmp/en.list" "$tmp/zh.list" > "$tmp/diff" 2>&1; then
    bad "file sets differ between docs/en and docs/zh-Hans"
    cat "$tmp/diff"
fi

heading_count() {
    awk '
        /^```/ { fence = !fence; next }
        !fence && /^#{1,6}[ \t]/ { n++ }
        END { print n + 0 }
    ' "$1"
}

pairs=0
while IFS= read -r rel; do
    [ -n "$rel" ] || continue
    e="$en/$rel"
    z="$zhdir/$rel"
    pairs=$((pairs + 1))

    empty=0
    for f in "$e" "$z"; do
        if [ ! -s "$f" ]; then
            bad "empty page: ${f#"$root"/}"
            empty=1
        fi
    done
    [ "$empty" -eq 0 ] || continue

    eh=$(heading_count "$e")
    zhc=$(heading_count "$z")
    if [ "$eh" -ne "$zhc" ]; then
        bad "heading count differs for $rel (en=$eh zh-Hans=$zhc)"
    fi

    for f in "$e" "$z"; do
        dir=$(dirname "$f")
        grep -oE '\]\([^)]+\.md[^)]*\)' "$f" \
            | sed -e 's/^](//' -e 's/)$//' -e 's/#.*$//' > "$tmp/links"
        while IFS= read -r target; do
            [ -n "$target" ] || continue
            case "$target" in
                http://*|https://*|mailto:*) continue ;;
            esac
            if [ ! -f "$dir/$target" ]; then
                bad "broken link in ${f#"$root"/}: $target"
            fi
        done < "$tmp/links"
    done

    map_key=${rel#./}
    if ! grep -qF "\`$map_key\`" "$map"; then
        bad "page not listed in docs/DOCS-MAP.md: $map_key"
    fi
done < "$tmp/en.list"

if [ "$fail" -ne 0 ]; then
    note "docs parity: FAILED"
    exit 1
fi

note "docs parity: OK ($pairs pages per language, headings and links aligned)"
