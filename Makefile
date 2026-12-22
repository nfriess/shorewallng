# Ubuntu 24.04's versioned toolchain (packages rustc-1.91 and cargo-1.91).
# Override with e.g. `make CARGO=cargo` to use another toolchain.
CARGO ?= cargo-1.91
# cargo-1.91 does not search its own directory for subcommands such as
# cargo-clippy (package rust-1.91-clippy) or for rustdoc (doc tests), so put
# it on PATH for those.
RUST_BIN ?= /usr/lib/rust-1.91/bin
# Extra cargo options for build, release and test (debian/rules passes
# --locked --offline).
CARGOFLAGS ?=

# Machine-local settings that must not be committed, such as OPENWRT_IP for
# openwrt-install. local.mk is gitignored; copy local.mk.example to start.
-include local.mk
export OPENWRT_IP

.PHONY: all build release run test golden golden-update clean perl-ref test-kernel test-packets test-nft test-cli size openwrt openwrt-install openwrt-test clippy install uninstall man deb

all: build

build:
	$(CARGO) build $(CARGOFLAGS)

release:
	$(CARGO) build --release $(CARGOFLAGS)

run:
	$(CARGO) run

test:
	PATH="$(RUST_BIN):$$PATH" $(CARGO) test $(CARGOFLAGS)

# Only the golden test (tests/golden.rs, also part of `make test`): the exact
# compiler and CLI output against the snapshot in tests/golden/.
golden:
	PATH="$(RUST_BIN):$$PATH" $(CARGO) test $(CARGOFLAGS) --test golden

# Rewrite both snapshots (tests/golden for iptables, tests/golden-nft for
# nftables) from the current output. Only for an intended change: review
# every hunk of `git diff tests/golden` and every change under
# tests/golden-nft afterwards.
golden-update:
	SW_GOLDEN_UPDATE=1 PATH="$(RUST_BIN):$$PATH" $(CARGO) test $(CARGOFLAGS) --test golden

clippy:
	PATH="$(RUST_BIN):$$PATH" $(CARGO) clippy --all-targets

# What an OpenWrt build leaves in this directory: USE_SOURCE_DIR makes the
# repository itself the SDK's package build directory (the same list as in
# .gitignore). The SDK and its built packages are left alone.
OPENWRT_BUILD_FILES := .source_dir .prepared* .configured* .built* .pkgdir \
	.quilt_* .dep_files .autoremove ipkg-* apk-*

clean:
	$(CARGO) clean
	rm -rf $(OPENWRT_BUILD_FILES)

# Regenerate tests/cases/*/perl/ from the Perl compiler (needs perl and ../old/shorewall).
perl-ref:
	tests/tools/gen-perl-ref.sh

# Opt-in kernel acceptance tests (unshare -rn only; never touches the host firewall).
test-kernel:
	PATH="$(RUST_BIN):$$PATH" $(CARGO) test --test kernel --test lock -- --ignored

# Opt-in packet tests: probes sent through a started firewall between network
# namespaces inside unshare -rnm (tests/packets.rs; never the host's network).
test-packets:
	PATH="$(RUST_BIN):$$PATH" $(CARGO) test --test packets -- --ignored

# Opt-in acceptance of the nftables back end's output by nft (tests/nft.rs):
# nft --check, a load and a listing, each inside unshare -rn (never the
# host's ruleset). Also the large test's output of both back ends loaded the
# same way (tests/largetest.rs; skipped without largetest/).
test-nft:
	PATH="$(RUST_BIN):$$PATH" $(CARGO) test --test nft --test largetest -- --ignored --nocapture

# Opt-in side-by-side tests of the lifecycle commands against a sandbox install
# of the original Shorewall 5.2.9 (staged from ../old/shorewall, read only),
# each side in its own unshare -rnm namespace.
test-cli:
	PATH="$(RUST_BIN):$$PATH" $(CARGO) test --test cli_side -- --ignored


size:
	$(CARGO) build --release
	@ls -l target/release/shorewallng | awk '{print "release binary: " $$5 " bytes"}'

# Build check with the OpenWrt SDK.
openwrt:
	$(MAKE) -C ../openwrt package/shorewallng/compile

# Copy the packages built by `make openwrt` to the OpenWrt test router at
# $(OPENWRT_IP) (set in local.mk or the environment) and install them there.
OPENWRT_PKGDIR := ../openwrt/bin/packages/x86_64/base
OPENWRT_RELEASE := $(shell sed -n 's/^PKG_RELEASE:=//p' pkg/openwrt/Makefile)
OPENWRT_APKS = shorewallng-$(VERSION)-r$(OPENWRT_RELEASE).apk shorewallng6-$(VERSION)-r$(OPENWRT_RELEASE).apk

openwrt-install:
	@test -n "$(OPENWRT_IP)" || { echo "OPENWRT_IP is not set: put OPENWRT_IP ?= <address> in local.mk (see local.mk.example)" >&2; exit 1; }
	scp -O $(addprefix $(OPENWRT_PKGDIR)/,$(OPENWRT_APKS)) root@$(OPENWRT_IP):/tmp/
	ssh root@$(OPENWRT_IP) 'apk add --allow-untrusted --force-reinstall $(addprefix /tmp/,$(OPENWRT_APKS))'

# Run nftestsuite on the router (its conf/testsuite.yaml names the router).
# OPENWRT_TEST_ARGS are passed to nftestsuite, for example
# OPENWRT_TEST_ARGS="-c conf/testsuite-nft.yaml" for the nftables back end.
OPENWRT_TEST_ARGS ?=

openwrt-test:
	cd ../../nftestsuite && PYTHONPATH=src python3 -m nftestsuite $(OPENWRT_TEST_ARGS)

# Man pages: DocBook XML in docs/man, rendered with the
# docbook-xsl manpages stylesheet into target/man (not committed). Offline:
# xmllint and xsltproc resolve the DTD and the stylesheet through the local
# XML catalog (packages xsltproc, docbook-xsl, docbook-xml). Any output from
# xmllint or xsltproc fails the build. @VERSION@ and @DATE@ in the sources
# are replaced with the crate version and SOURCE_DATE_EPOCH (or today).
# The `.it 1 an-trap` lines that docbook-xsl 1.79.2 writes in admonitions are
# removed: groff 1.23 no longer defines an-trap and warns on every page.
MAN_XSL  ?= /usr/share/xml/docbook/stylesheet/docbook-xsl/manpages/docbook.xsl
VERSION  := $(shell sed -n 's/^version *= *"\(.*\)"/\1/p' Cargo.toml | head -n 1)
MAN_DATE := $(shell date -u -d "@$${SOURCE_DATE_EPOCH:-$$(date +%s)}" +%Y-%m-%d)

MAN_SRC   := $(wildcard docs/man/*.xml)
# Stamp of the last complete render; `make install MANDIR=...` re-renders
# when it is missing or older than a source or Cargo.toml (the version).
MAN_STAMP := target/man/.stamp

define render_man
	mkdir -p target/man
	rm -f $(MAN_STAMP) target/man/*.5 target/man/*.8
	@set -e; for f in $(MAN_SRC); do \
	    log=$$(sed -e 's/@VERSION@/$(VERSION)/g' -e 's/@DATE@/$(MAN_DATE)/g' $$f | \
	        xmllint --nonet --valid - 2>&1 >/dev/null) || { echo "$$f:"; echo "$$log"; exit 1; }; \
	    if [ -n "$$log" ]; then echo "$$f:"; echo "$$log"; exit 1; fi; \
	    log=$$(sed -e 's/@VERSION@/$(VERSION)/g' -e 's/@DATE@/$(MAN_DATE)/g' $$f | \
	        (cd target/man && xsltproc --nonet \
	            --param man.authors.section.enabled 0 \
	            --param man.output.quietly 1 \
	            $(MAN_XSL) - 2>&1)) || { echo "$$f:"; echo "$$log"; exit 1; }; \
	    if [ -n "$$log" ]; then echo "$$f:"; echo "$$log"; exit 1; fi; \
	done
	sed -i '/^\.it 1 an-trap$$/d' target/man/*.5 target/man/*.8
	touch $(MAN_STAMP)
	@ls target/man | wc -l | sed 's|$$| pages in target/man|'
endef

# `make man` always re-renders.
man:
	$(render_man)

$(MAN_STAMP): $(MAN_SRC) Cargo.toml
	$(render_man)

# Installation. Use DESTDIR for staging (no root needed);
# nothing here runs the compiled firewall or touches systemd. Existing
# configuration directories and defaults files are left alone. share/runtime
# is not installed: the binary has it built in.
PREFIX   ?= /usr
SBINDIR  ?= $(PREFIX)/sbin
SHAREDIR ?= $(PREFIX)/share/shorewallng
CONFDIR  ?= /etc
INSTALL  ?= install
# Optional parts; each is skipped when empty (the default):
#   MANDIR        man pages, e.g. $(PREFIX)/share/man (rendered first when
#                 target/man is missing or stale; needs xsltproc,
#                 docbook-xsl, docbook-xml and xmllint)
#   SERVICEDIR    systemd units, e.g. /usr/lib/systemd/system
#   INITDIR       SysV init scripts, e.g. /etc/init.d
#   SYSCONFDIR    defaults files (OPTIONS, STARTOPTIONS, ...), e.g.
#                 /etc/default (Debian) or /etc/sysconfig (Red Hat)
MANDIR       ?=
SERVICEDIR   ?=
INITDIR      ?=
SYSCONFDIR   ?=

# Paths written into the units and the init script: SBINDIR, and the
# defaults directory (SYSCONFDIR, or /etc/default when it is not installed).
DEFAULTSDIR = $(if $(SYSCONFDIR),$(SYSCONFDIR),/etc/default)
UNIT_SED = -e 's|/usr/sbin/|$(SBINDIR)/|g' -e 's|/etc/default/|$(DEFAULTSDIR)/|g'
INIT_SED = -e 's|^SBINDIR=.*|SBINDIR=$(SBINDIR)|' -e 's|^SYSCONFDIR=.*|SYSCONFDIR=$(DEFAULTSDIR)|'
# The IPv6 init script: PRODUCT and the LSB header.
INIT6_SED = -e 's/^PRODUCT=shorewallng$$/PRODUCT=shorewallng6/' \
	-e 's/^\(. Provides: *\)shorewallng$$/\1shorewallng6/' \
	-e 's/^\(. Should-Start:.*\)$$/\1 shorewallng/' \
	-e 's/^\(. Short-Description: shorewallng\) IPv4/\1 IPv6/'

install: release $(if $(MANDIR),$(MAN_STAMP))
	$(INSTALL) -d $(DESTDIR)$(SBINDIR) $(DESTDIR)$(SHAREDIR)
	$(INSTALL) -m 0755 target/release/shorewallng $(DESTDIR)$(SBINDIR)/shorewallng
	ln -sf shorewallng $(DESTDIR)$(SBINDIR)/shorewallng6
	cd share && find . -type d ! -path './configfiles*' ! -path './runtime*' -exec $(INSTALL) -d $(DESTDIR)$(SHAREDIR)/{} \;
	cd share && find . -type f ! -path './configfiles/*' ! -path './runtime/*' -exec $(INSTALL) -m 0644 {} $(DESTDIR)$(SHAREDIR)/{} \;
	chmod 0755 $(DESTDIR)$(SHAREDIR)/wait4ifup
	for f in 4 6; do \
	    if [ $$f = 6 ]; then d=$(DESTDIR)$(CONFDIR)/shorewallng6; else d=$(DESTDIR)$(CONFDIR)/shorewallng; fi; \
	    if [ ! -d $$d ]; then \
	        $(INSTALL) -d -m 0700 $$d; \
	        for c in share/configfiles/ipv$$f/*; do $(INSTALL) -m 0600 $$c $$d/; done; \
	    fi; \
	done
	if [ -n "$(MANDIR)" ]; then \
	    $(INSTALL) -d $(DESTDIR)$(MANDIR)/man5 $(DESTDIR)$(MANDIR)/man8; \
	    for m in target/man/*.5; do $(INSTALL) -m 0644 $$m $(DESTDIR)$(MANDIR)/man5/; done; \
	    for m in target/man/*.8; do $(INSTALL) -m 0644 $$m $(DESTDIR)$(MANDIR)/man8/; done; \
	fi
	if [ -n "$(SERVICEDIR)" ]; then \
	    $(INSTALL) -d $(DESTDIR)$(SERVICEDIR); \
	    for p in shorewallng shorewallng6; do \
	        sed $(UNIT_SED) pkg/$$p.service > $(DESTDIR)$(SERVICEDIR)/$$p.service; \
	        chmod 0644 $(DESTDIR)$(SERVICEDIR)/$$p.service; \
	    done; \
	fi
	if [ -n "$(INITDIR)" ]; then \
	    $(INSTALL) -d $(DESTDIR)$(INITDIR); \
	    sed $(INIT_SED) pkg/init.sh > $(DESTDIR)$(INITDIR)/shorewallng; \
	    sed $(INIT_SED) $(INIT6_SED) pkg/init.sh > $(DESTDIR)$(INITDIR)/shorewallng6; \
	    chmod 0755 $(DESTDIR)$(INITDIR)/shorewallng $(DESTDIR)$(INITDIR)/shorewallng6; \
	fi
	if [ -n "$(SYSCONFDIR)" ]; then \
	    $(INSTALL) -d $(DESTDIR)$(SYSCONFDIR); \
	    for p in shorewallng shorewallng6; do \
	        [ -e $(DESTDIR)$(SYSCONFDIR)/$$p ] || $(INSTALL) -m 0644 pkg/default $(DESTDIR)$(SYSCONFDIR)/$$p; \
	    done; \
	fi

# Removes what install installed, with the same variables (and the
# SHAREDIR/runtime copy and, given LOGROTATEDIR, the logrotate file of the
# start-up log that older versions installed). Keeps the
# configuration (CONFDIR/shorewallng[6], the defaults files) and the state
# in /var/lib/shorewallng[6]. Stop and disable the services first.
uninstall:
	rm -f $(DESTDIR)$(SBINDIR)/shorewallng $(DESTDIR)$(SBINDIR)/shorewallng6
	cd share && find . -type f ! -path './configfiles/*' -exec rm -f $(DESTDIR)$(SHAREDIR)/{} \;
	cd share && find . -mindepth 1 -depth -type d ! -path './configfiles*' -exec rmdir $(DESTDIR)$(SHAREDIR)/{} \; 2>/dev/null || true
	rmdir $(DESTDIR)$(SHAREDIR) 2>/dev/null || true
	if [ -n "$(MANDIR)" ]; then \
	    rm -f $(DESTDIR)$(MANDIR)/man5/shorewallng*.5 \
	          $(DESTDIR)$(MANDIR)/man8/shorewallng.8 $(DESTDIR)$(MANDIR)/man8/shorewallng6.8; \
	fi
	if [ -n "$(SERVICEDIR)" ]; then \
	    rm -f $(DESTDIR)$(SERVICEDIR)/shorewallng.service $(DESTDIR)$(SERVICEDIR)/shorewallng6.service; \
	fi
	if [ -n "$(INITDIR)" ]; then \
	    rm -f $(DESTDIR)$(INITDIR)/shorewallng $(DESTDIR)$(INITDIR)/shorewallng6; \
	fi
	if [ -n "$(LOGROTATEDIR)" ]; then \
	    rm -f $(DESTDIR)$(LOGROTATEDIR)/shorewallng; \
	fi
	@echo "Kept: $(DESTDIR)$(CONFDIR)/shorewallng, $(DESTDIR)$(CONFDIR)/shorewallng6$(if $(SYSCONFDIR),$(comma) $(DESTDIR)$(SYSCONFDIR)/shorewallng[6]) and /var/lib/shorewallng[6]"

comma := ,

# Debian packages: a clean build tree in target/deb with
# pkg/deb copied in as debian/ and the crates vendored (offline, from the
# local cargo registry), built with dpkg-buildpackage as a normal user under
# fakeroot. The .deb files are left in target/deb. Never installed here.
DEB_DIR := target/deb
DEB_SRC := $(DEB_DIR)/shorewallng-$(VERSION)

deb:
	@v=$$(dpkg-parsechangelog -l pkg/deb/changelog -S Version) && \
	    [ "$$v" = "$(VERSION)" ] || { echo "pkg/deb/changelog version ($$v) differs from Cargo.toml ($(VERSION))"; exit 1; }
	rm -rf $(DEB_DIR)
	mkdir -p $(DEB_SRC)
	tar -cf - --anchored \
	    --exclude=./.git --exclude=./target --exclude=./largetest \
	    --exclude=./debian --exclude=./vendor --exclude=./.cargo \
	    --exclude=./.source_dir --exclude='./.prepared*' --exclude='./.configured*' \
	    --exclude='./.built*' --exclude=./.pkgdir --exclude='./.quilt_*' \
	    --exclude=./.dep_files --exclude=./.autoremove \
	    --exclude='./ipkg-*' --exclude='./apk-*' . | tar -xf - -C $(DEB_SRC)
	@if [ -e $(DEB_SRC)/largetest ] || [ -e $(DEB_SRC)/target ]; then \
	    echo "largetest or target leaked into $(DEB_SRC)"; exit 1; fi
	cp -a pkg/deb $(DEB_SRC)/debian
	cd $(DEB_SRC) && $(CARGO) vendor --offline --locked vendor >/dev/null
	mkdir -p $(DEB_SRC)/.cargo
	printf '%s\n' '[source.crates-io]' 'replace-with = "vendored-sources"' '' \
	    '[source.vendored-sources]' 'directory = "vendor"' > $(DEB_SRC)/.cargo/config.toml
	cd $(DEB_SRC) && dpkg-buildpackage -us -uc -b -rfakeroot
	@ls -l $(DEB_DIR)/*.deb
