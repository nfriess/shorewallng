#!/bin/sh
# Stage a sandbox install of the original Shorewall 5.2.9 (the shell CLI and
# the Perl compiler, IPv4 and IPv6) for the side-by-side CLI tests
# (tests/cli_side.rs, `make test-cli`).
#
# The old tree is only read: Shorewall-core, Shorewall and Shorewall6 are
# copied into <dest>/src and the copies are prepared the way Shorewall's
# release script prepares a tarball (version number in the installers,
# lib.installer next to each installer, Shorewall6's installer, the
# *.annotated configuration files). The installers then run with a sandbox
# shorewallrc (SANDBOX=Yes, every path under <dest>/sandbox), as an ordinary
# user. Nothing outside <dest> is written.
#
# A DESTDIR install is not usable here: the installers write the run-time
# paths (SHAREDIR in sbin/shorewall, the shorewallrc that lib.cli sources)
# without DESTDIR, so the staged CLI would read /usr/share/shorewall.
# Installing to sandbox paths gives the same tree, runnable in place.
#
# --sorted: make the staged Perl compiler iterate hashes in sorted order, as
# it does with --test (sortkeysiftest and friends). Outside --test, Perl
# 5.2.9 walks some hashes (the interfaces of a zone, ...) in Perl's hash
# order, which only reorders rules that match different interfaces;
# shorewallng always uses the sorted order. With --sorted, the side-by-side
# tests compare like with like. Only the copy in <dest> is changed.
#
# Usage: tests/tools/stage-old-shorewall.sh [--sorted] <dest>
# Env:   SHOREWALL_SRC  the old tree (default: <repo>/../old/shorewall)
set -eu

sorted=
if [ "${1:-}" = --sorted ]; then
    sorted=Yes
    shift
fi
[ $# -eq 1 ] || { echo "usage: $0 [--sorted] <dest>" >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
src=${SHOREWALL_SRC:-$root/../old/shorewall}
dest=$1

[ -d "$src/Shorewall-core" ] && [ -d "$src/Shorewall/Perl" ] && [ -d "$src/Shorewall6" ] || { echo "Shorewall sources not found in $src" >&2; exit 1; }
mkdir -p "$dest"
dest=$(cd "$dest" && pwd)
sb=$dest/sandbox
rm -rf "$dest/src" "$sb"
mkdir -p "$dest/src" "$sb"

for d in Shorewall-core Shorewall Shorewall6; do
    cp -R "$src/$d" "$dest/src/$d"
done
s=$dest/src
# what the release script does; the version is the Perl compiler's, so that
# the CLI does not warn about a version mismatch
version=$(sed -n "s/^[[:space:]]*VERSION[[:space:]]*=> '\([^']*\)'.*/\1/p" "$s/Shorewall/Perl/Shorewall/Config.pm" | head -n 1)
[ -n "$version" ] || version=5.2.9
for d in Shorewall-core Shorewall; do
    sed -i "s/^VERSION=xxx.*/VERSION=$version/" "$s/$d/install.sh"
done
if [ -n "$sorted" ]; then
    perl=$s/Shorewall/Perl/Shorewall
    sed -i -e 's/return sort keys %$hashref if $test;/return sort keys %$hashref;/' \
           -e 's/return sort values %$hashref if $test;/return sort values %$hashref;/' \
           -e 's/return $test ? sort @_ : @_;/return sort @_;/' "$perl/Config.pm"
    sed -i -e 's/( $test ? sort { $a->\[0\] cmp $b->\[0\] } @$\([a-z_]*\) : @$[a-z_]* )/( sort { $a->[0] cmp $b->[0] } @$\1 )/' "$perl/Misc.pm" "$perl/Chains.pm"
    sed -i -e 's/return sort { $a->{name} cmp $b->{name} } values %$hashref if $test;/return sort { $a->{name} cmp $b->{name} } values %$hashref;/' "$perl/Chains.pm"
    grep -qF 'return sort { $a->{name} cmp $b->{name} } values %$hashref;' "$perl/Chains.pm" || { echo "--sorted: Chains.pm was not patched" >&2; exit 1; }
    for p in 'return sort keys %$hashref;' 'return sort values %$hashref;' 'return sort @_;'; do
        grep -qF "$p" "$perl/Config.pm" || { echo "--sorted: Config.pm was not patched ($p)" >&2; exit 1; }
    done
    for f in Misc.pm Chains.pm; do
        ! grep -q '$test ? sort' "$perl/$f" || { echo "--sorted: $f was not patched" >&2; exit 1; }
    done
fi
cp "$s/Shorewall/install.sh" "$s/Shorewall6/install.sh"
cp "$s/Shorewall-core/lib.installer" "$s/Shorewall/"
cp "$s/Shorewall-core/lib.installer" "$s/Shorewall6/"
for d in Shorewall Shorewall6; do
    for f in "$s/$d"/configfiles/*; do
        case $f in *.annotated) ;; *) cp "$f" "$f.annotated" ;; esac
    done
done

cat > "$dest/shorewallrc" <<EOF
BUILD=linux
HOST=linux
INSTALLDIR=$sb
PREFIX=$sb/usr
SHAREDIR=$sb/usr/share
LIBEXECDIR=$sb/usr/share
PERLLIBDIR=$sb/usr/share/shorewall
CONFDIR=$sb/etc
SBINDIR=$sb/sbin
MANDIR=
INITDIR=
INITSOURCE=
INITFILE=
AUXINITSOURCE=
AUXINITFILE=
SERVICEDIR=
SERVICEFILE=
SYSCONFFILE=
SYSCONFDIR=
SPARSE=
ANNOTATED=
VARLIB=$sb/var/lib
VARDIR=$sb/var/lib/\$PRODUCT
DEFAULT_PAGER=
SANDBOX=Yes
EOF

for d in Shorewall-core Shorewall Shorewall6; do
    (cd "$s/$d" && sh ./install.sh "$dest/shorewallrc") > "$dest/install-$d.log" 2>&1 || {
        echo "installing $d failed:" >&2
        tail -20 "$dest/install-$d.log" >&2
        exit 1
    }
done

[ -x "$sb/sbin/shorewall" ] && [ -f "$sb/usr/share/shorewall/compiler.pl" ] && [ -f "$sb/usr/share/shorewall6/version" ] || {
    echo "the sandbox install is incomplete" >&2
    exit 1
}
grep -q "$sb/usr/share/shorewall/shorewallrc" "$sb/sbin/shorewall" || { echo "sbin/shorewall does not use the sandbox shorewallrc" >&2; exit 1; }
echo "$sb"
