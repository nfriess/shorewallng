#
# OpenWrt packages shorewallng and shorewallng6, built
# directly from a local Rust source tree with USE_SOURCE_DIR: $(PKG_BUILD_DIR)
# becomes a symlink to the tree.
#
# This Makefile refers only to ./files and $(USE_SOURCE_DIR), so it works
# from pkg/openwrt/ in the shorewallng repository and through a symlink to
# that directory at package/shorewallng in the SDK.
# USE_SOURCE_DIR defaults to a path relative to this Makefile's real location
# (symlinks resolved):
#   .../pkg/openwrt/Makefile           -> ../..  (the repository itself)
#   <sdk>/package/shorewallng/Makefile -> ../../../shorewallng
#                                         (the crate next to the SDK)
# Override with e.g.
#   make package/shorewallng/compile USE_SOURCE_DIR=/path/to/shorewallng
#
# The feed's config patches (LOG_LEVEL, SUBSYSLOCK, PATH) are applied with
# sed (files/openwrt-conf.sed, and SUBSYSLOCK per product in InstallConf) to
# the staged configuration in Package/*/install, not with quilt: with
# USE_SOURCE_DIR, patches would edit the source tree through the symlink.
#
# Two layouts of OpenWrt's Rust support are supported, chosen by what the
# SDK has (RUST_IN_OPENWRT below):
#   - Rust in OpenWrt itself ($(INCLUDE_DIR)/rust-package.mk; snapshot SDKs):
#     a prebuilt host toolchain, and the target's std from the package
#     libstd-rust. std is linked dynamically (libstd-<id>.so) when the SDK
#     prefers it (CONFIG_RUST_PREFER_DYNAMIC, the default), and the package
#     then depends on libstd-rust. With CONFIG_RUST_PANIC_IMMEDIATE_ABORT
#     (the default) every crate, std included, aborts on a panic at once:
#     the panic hook does not run, so a panic prints no report and does not
#     exit with status 70.
#   - Rust in the packages feed (feeds/packages/lang/rust; OpenWrt 25.12):
#     the host toolchain is the package rust/host and std is linked
#     statically.
#

PKG_DIR_REAL:=$(realpath $(dir $(lastword $(MAKEFILE_LIST))))

include $(TOPDIR)/rules.mk

USE_SOURCE_DIR ?= $(abspath $(if $(filter %/pkg/openwrt,$(PKG_DIR_REAL)),\
	$(PKG_DIR_REAL)/../..,$(PKG_DIR_REAL)/../../../shorewallng))

PKG_NAME:=shorewallng
# Take the version from Cargo.toml so the two never drift apart.
PKG_VERSION:=$(shell sed -n 's/^version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' \
	$(USE_SOURCE_DIR)/Cargo.toml 2>/dev/null | head -n1)
PKG_RELEASE:=1

PKG_MAINTAINER:=Nathan Friess <nathan.friess@gmail.com>
# GPL-2.0-or-later as a whole; 25 of the action files installed in
# /usr/share/shorewallng/Actions allow only version 2 (see their headers
# and AUTHORS). The LGPL sample configurations are not installed here.
PKG_LICENSE:=GPL-2.0-or-later GPL-2.0-only
PKG_LICENSE_FILES:=COPYING

RUST_IN_OPENWRT:=$(if $(wildcard $(INCLUDE_DIR)/rust-package.mk),1)

# With Rust in OpenWrt, rust-package.mk adds the build dependency on
# libstd-rust itself.
ifeq ($(RUST_IN_OPENWRT),)
PKG_BUILD_DEPENDS:=rust/host
endif
PKG_BUILD_PARALLEL:=1

# Compiled-in OpenWrt defaults (VARLIB=/lib); the vardir files installed
# below move VARDIR to /tmp/state/shorewallng[6], and they take precedence.
RUST_PKG_FEATURES:=openwrt

include $(INCLUDE_DIR)/package.mk
ifneq ($(RUST_IN_OPENWRT),)
include $(INCLUDE_DIR)/rust-package.mk
# The architectures with a Rust target, and libstd-rust when std is linked
# dynamically (a Kconfig condition on RUST_PREFER_DYNAMIC).
SHOREWALLNG_RUST_DEPENDS:=$(RUST_PKG_DEPENDS)
else
include $(TOPDIR)/feeds/packages/lang/rust/rust-package.mk
SHOREWALLNG_RUST_DEPENDS:=$(RUST_ARCH_DEPENDS)
endif

define Package/shorewallng/Default
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Firewall
  URL:=https://github.com/nfriess/shorewallng
endef

# The core of nftables only. The kernel modules of the other features are
# optional (listed in the description): a configuration that needs a
# missing one fails to compile, and the error names the package (the
# capability probe). The iptables back end's programs and modules are not
# dependencies either.
define Package/shorewallng
  $(call Package/shorewallng/Default)
  TITLE:=shorewallng zone-based firewall compiler (IPv4)
  DEPENDS:=$(SHOREWALLNG_RUST_DEPENDS) +ip +nftables-json +kmod-nft-core +kmod-nft-nat \
	+kmod-nft-fib +kmod-nf-log
endef

define Package/shorewallng/description
  shorewallng is a zone-based firewall compiler for nftables and iptables.
  It compiles the configuration in /etc/shorewallng into a shell script
  that runs on the router. This package is the IPv4 product and the shared
  files.
  .
  Disable firewall4 (/etc/init.d/firewall disable and stop): its
  table inet fw4 would filter the traffic as well.
  .
  Optional packages, for the features that need them: kmod-nft-connlimit
  (CONNLIMIT), kmod-nft-xfrm (IPsec zones and options),
  kmod-nfnetlink-log (NFLOG), kmod-nft-queue (QUEUE, NFQUEUE),
  kmod-nft-tproxy and kmod-nft-socket (TPROXY), kmod-nft-arp (arprules),
  kmod-nft-bridge, kmod-nf-nathelper and kmod-nf-nathelper-extra (the
  conntrack helpers).
  .
  BACKEND=iptables in shorewallng.conf needs iptables-nft (ip6tables-nft for
  IPv6), kmod-ipt-conntrack, kmod-ipt-nat, kmod-ipt-raw, kmod-ipt-hashlimit
  and iptables-mod-hashlimit (kmod-ipt-raw6 and kmod-ipt-nat6 for IPv6).
endef

define Package/shorewallng6
  $(call Package/shorewallng/Default)
  TITLE:=shorewallng zone-based firewall compiler (IPv6)
  DEPENDS:=+shorewallng @IPV6
endef

define Package/shorewallng6/description
  shorewallng is a zone-based firewall compiler for nftables and iptables.
  This package is the IPv6 product: the shorewallng6 command, its
  configuration in /etc/shorewallng6 and its service.
endef

define Package/shorewallng/conffiles
/etc/shorewallng/
endef

define Package/shorewallng6/conffiles
/etc/shorewallng6/
endef

# Build/Prepare comes from package.mk (USE_SOURCE_DIR: symlink the tree).
# Build/Compile comes from rust-package.mk (`cargo install` for the target
# triple into $(PKG_INSTALL_DIR)).

# The release profile of Cargo.toml, as `make release` and `make deb` build
# it. rust-values.mk puts CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true, and
# CARGO_PROFILE_RELEASE_PANIC=unwind (Rust in the packages feed) or abort
# (Rust in OpenWrt, unwind with CONFIG_DEBUG), in the environment of every
# Rust package's cargo, and environment variables override
# [profile.release]. These assignments come after OpenWrt's on the same
# command line, so they win: the binary aborts on a panic and has no
# overflow checks. With Rust in the packages feed the panic hook reports
# the panic and exits with status 70; with Rust in OpenWrt,
# -Cpanic=immediate-abort (see above) aborts before any hook runs.
CARGO_PKG_VARS += \
	CARGO_PROFILE_RELEASE_PANIC=abort \
	CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=false

# With panic=abort nothing unwinds, but the binary would still hold the
# unwind tables (.eh_frame, .eh_frame_hdr and .gcc_except_table, or
# .ARM.exidx and .ARM.extab on 32-bit ARM), from our code and from the
# target's prebuilt std. The linker leaves them out (files/no-unwind.ld,
# which keeps the .eh_frame of crtbegin and crtend). OpenWrt's strip step
# (RSTRIP, sstrip by default) keeps every loaded section, so it would not
# remove them. They are left out at the link rather than removed afterwards
# with objcopy: objcopy drops the binary's GNU_RELRO segment when it removes
# a loaded section, and it would leave crtbegin registering an address that
# is no longer mapped, which crashes the binary at start-up.
# With Rust in OpenWrt, rust-values.mk already passes
# -Cforce-unwind-tables=no and std is in libstd-<id>.so, so there are fewer
# tables to leave out, but those of the statically linked C objects (libgcc)
# remain; nothing unwinds there either, so the same link options apply.
# RUSTFLAGS applies to the target only (cargo builds for a --target), not
# to build scripts or proc macros.
CARGO_RUSTFLAGS += -Clink-arg=-Wl,--no-eh-frame-hdr \
	-Clink-arg=-Wl,-T,$(PKG_DIR_REAL)/files/no-unwind.ld

# $(1): staged configuration file, $(2): product. Fails the build when an
# edit of InstallConf's sed did not apply (the template changed).
define CheckConf
	grep -qx 'LOG_LEVEL="warn"' $(1) && \
	grep -qx 'SUBSYSLOCK=/var/lock/$(2)' $(1) && \
	grep -qx 'PATH="/usr/sbin:/usr/bin:/sbin:/bin"' $(1) || \
	{ echo "files/openwrt-conf.sed did not apply to $(1)"; false; }
endef

# $(1): package root, $(2): product, $(3): ipv4 or ipv6, $(4): vardir file.
define InstallConf
	$(INSTALL_DIR) $(1)/etc/$(2)
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/share/configfiles/$(3)/* $(1)/etc/$(2)/
	sed -f ./files/openwrt-conf.sed -e 's|^SUBSYSLOCK=|SUBSYSLOCK=/var/lock/$(2)|' \
		$(PKG_BUILD_DIR)/share/configfiles/$(3)/$(2).conf > $(1)/etc/$(2)/$(2).conf
	$(call CheckConf,$(1)/etc/$(2)/$(2).conf,$(2))
	$(INSTALL_DATA) ./files/$(4) $(1)/etc/$(2)/vardir
endef

# The share tree without Samples and the configuration templates (no
# documentation on OpenWrt), and without runtime/ (built into the binary).
# wait4ifup (from the share tree) is made executable.
define Package/shorewallng/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/bin/shorewallng $(1)/usr/sbin/
	$(INSTALL_DIR) $(1)/usr/share/shorewallng
	cd $(PKG_BUILD_DIR)/share && find . -type d ! -path './Samples*' ! -path './configfiles*' \
		! -path './runtime*' -exec $(INSTALL_DIR) $(1)/usr/share/shorewallng/{} \;
	cd $(PKG_BUILD_DIR)/share && find . -type f ! -path './Samples/*' ! -path './configfiles/*' \
		! -path './runtime/*' -exec $(INSTALL_DATA) {} $(1)/usr/share/shorewallng/{} \;
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/share/wait4ifup $(1)/usr/share/shorewallng/
	$(call InstallConf,$(1),shorewallng,ipv4,vardir)
	$(INSTALL_DIR) $(1)/etc/init.d $(1)/etc/hotplug.d/iface
	$(INSTALL_BIN) ./files/shorewallng.init $(1)/etc/init.d/shorewallng
	$(INSTALL_BIN) ./files/hotplug_iface $(1)/etc/hotplug.d/iface/05-shorewallng
endef

define Package/shorewallng6/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(LN) shorewallng $(1)/usr/sbin/shorewallng6
	$(call InstallConf,$(1),shorewallng6,ipv6,vardir6)
	$(INSTALL_DIR) $(1)/etc/init.d $(1)/etc/hotplug.d/iface
	$(INSTALL_BIN) ./files/shorewallng6.init $(1)/etc/init.d/shorewallng6
	$(INSTALL_BIN) ./files/hotplug_iface6 $(1)/etc/hotplug.d/iface/05-shorewallng6
endef

# No preinst or postinst of our own: OpenWrt's default post-install script
# enables and starts the init scripts, and the package leaves that alone.

$(eval $(call BuildPackage,shorewallng))
$(eval $(call BuildPackage,shorewallng6))

# USE_SOURCE_DIR disables OpenWrt's timestamp-based autorebuild, so source
# edits would go unnoticed. Always rerun the compile step instead; cargo's
# own incremental build makes this cheap when nothing changed.
$(STAMP_BUILT): FORCE
