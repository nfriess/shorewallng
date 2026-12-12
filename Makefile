# Use cargo from PATH; fall back to the rustup stable toolchain if it isn't there.
ifeq ($(shell command -v cargo 2>/dev/null),)
export PATH := $(HOME)/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin:$(PATH)
endif

CARGO ?= cargo

.PHONY: all build release run test clean perl-ref test-kernel cov size openwrt clippy install

all: build

build:
	$(CARGO) build

release:
	$(CARGO) build --release

run:
	$(CARGO) run

test:
	$(CARGO) test

clippy:
	$(CARGO) clippy --all-targets

clean:
	$(CARGO) clean

# Regenerate tests/cases/*/perl/ from the Perl compiler (needs perl and ../old/shorewall).
perl-ref:
	tests/tools/gen-perl-ref.sh

# Opt-in kernel acceptance tests (unshare -rn only; never touches the host firewall).
test-kernel:
	$(CARGO) test --test kernel -- --ignored

cov:
	$(CARGO) llvm-cov

size:
	$(CARGO) build --release
	@ls -l target/release/shorewallng | awk '{print "release binary: " $$5 " bytes"}'

# Build check with the OpenWrt SDK.
openwrt:
	$(MAKE) -C ../openwrt package/shorewallng/compile

# Installation (plan 6.3). Use DESTDIR for staging; nothing here runs the
# compiled firewall. Existing configuration directories are left alone.
PREFIX   ?= /usr
SBINDIR  ?= $(PREFIX)/sbin
SHAREDIR ?= $(PREFIX)/share/shorewallng
CONFDIR  ?= /etc
INSTALL  ?= install

install: release
	$(INSTALL) -d $(DESTDIR)$(SBINDIR) $(DESTDIR)$(SHAREDIR)
	$(INSTALL) -m 0755 target/release/shorewallng $(DESTDIR)$(SBINDIR)/shorewallng
	ln -sf shorewallng $(DESTDIR)$(SBINDIR)/shorewallng6
	cd share && find . -type d ! -path './configfiles*' -exec $(INSTALL) -d $(DESTDIR)$(SHAREDIR)/{} \;
	cd share && find . -type f ! -path './configfiles/*' -exec $(INSTALL) -m 0644 {} $(DESTDIR)$(SHAREDIR)/{} \;
	for f in 4 6; do \
	    if [ $$f = 6 ]; then d=$(DESTDIR)$(CONFDIR)/shorewallng6; else d=$(DESTDIR)$(CONFDIR)/shorewallng; fi; \
	    if [ ! -d $$d ]; then \
	        $(INSTALL) -d -m 0700 $$d; \
	        for c in share/configfiles/ipv$$f/*; do $(INSTALL) -m 0600 $$c $$d/; done; \
	    fi; \
	done
