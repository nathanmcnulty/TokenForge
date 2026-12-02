#!/bin/sh
# Run the documented install block against a disposable archive and directory.
set -eu

repo=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
archive="$work/TokenForge-VERSION-linux-x64.tar.gz"
export HOME="$work/home"
package="$HOME/.local/opt/tokenforge/VERSION-linux-x64"
export marker="$work/version-ran" extract_marker="$work/tar-ran"
export real_tar
real_tar=$(command -v tar)
mkdir payload bin
cat > payload/tokenforge <<'EOF'
#!/bin/sh
test "$1" = --version || exit 1
touch "$marker"
EOF
chmod +x payload/tokenforge
"$real_tar" -czf "$archive" -C payload .
cat > bin/tar <<'EOF'
#!/bin/sh
touch "$extract_marker"
exec "$real_tar" "$@"
EOF
chmod +x bin/tar
export PATH="$work/bin:$PATH"

digest=$(sha256sum "$archive")
digest=${digest%% *}
awk '/^```sh$/ { block=1; next } block && /^```$/ { exit } block' \
    "$repo/docs/goal6-operator-runbook.md" > install.template
make_install() {
    sed -e "s|/absolute/reviewed/TokenForge-VERSION-linux-x64.tar.gz|$archive|" \
        -e "s/TRUSTED_EXPECTED_SHA256/$1/" install.template > install.sh
}
expect_failure() {
    if sh install.sh > install.log 2>&1; then
        printf '%s\n' "Install unexpectedly succeeded ($1)" >&2
        exit 1
    fi
    test ! -e "$extract_marker"
    test ! -e "$marker"
}

make_install "$(printf '%064d' 0)"
expect_failure 'incorrect digest'
test ! -e "$package"

make_install "$digest"
mkdir -p "$package"
cp payload/tokenforge "$package/tokenforge"
expect_failure 'occupied destination'
cmp payload/tokenforge "$package/tokenforge"
rm "$package/tokenforge"
rmdir "$package"

sh install.sh
test -f "$extract_marker"
test -f "$marker"
printf '%s\n' 'Runbook install passed wrong digest, occupied destination, and fresh destination cases'
