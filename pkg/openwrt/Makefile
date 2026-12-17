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
PKG_LICENSE:=GPL-2.0-or-later
PKG_LICENSE_FILES:=COPYING

PKG_BUILD_DEPENDS:=rust/host
PKG_BUILD_PARALLEL:=1

# Compiled-in OpenWrt defaults (VARLIB=/lib); the vardir files installed
# below move VARDIR to /tmp/state/shorewallng[6], and they take precedence.
RUST_PKG_FEATURES:=openwrt

include $(INCLUDE_DIR)/package.mk
include $(TOPDIR)/feeds/packages/lang/rust/rust-package.mk

define Package/shorewallng/Default
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Firewall
  URL:=https://github.com/nfriess/shorewallng
endef

define Package/shorewallng
  $(call Package/shorewallng/Default)
  TITLE:=Shorewall NG firewall configuration tool (IPv4)
  DEPENDS:=$(RUST_ARCH_DEPENDS) +ip +iptables +kmod-ipt-conntrack +kmod-ipt-nat \
	+kmod-ipt-hashlimit +kmod-ipt-raw +iptables-mod-hashlimit
endef

define Package/shorewallng/description
  Shorewall NG is a Rust port of the Shoreline Firewall (Shorewall 5.2.9),
  a high-level tool for configuring Netfilter (iptables). It compiles the
  configuration in /etc/shorewallng into a shell script that runs on the
  router; no Perl is needed. This package is the IPv4 product and the
  shared files.
endef

define Package/shorewallng6
  $(call Package/shorewallng/Default)
  TITLE:=Shorewall NG firewall configuration tool (IPv6)
  DEPENDS:=+shorewallng @IPV6 +ip6tables +kmod-ipt-raw6 +kmod-ipt-nat6
endef

define Package/shorewallng6/description
  Shorewall NG is a Rust port of the Shoreline Firewall (Shorewall 5.2.9).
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
	chmod 0700 $(1)/etc/$(2)
	$(INSTALL_CONF) $(PKG_BUILD_DIR)/share/configfiles/$(3)/* $(1)/etc/$(2)/
	sed -f ./files/openwrt-conf.sed -e 's|^SUBSYSLOCK=|SUBSYSLOCK=/var/lock/$(2)|' \
		$(PKG_BUILD_DIR)/share/configfiles/$(3)/$(2).conf > $(1)/etc/$(2)/$(2).conf
	$(call CheckConf,$(1)/etc/$(2)/$(2).conf,$(2))
	$(INSTALL_CONF) ./files/$(4) $(1)/etc/$(2)/vardir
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

# Installed but not enabled, as on the other platforms: OpenWrt's default
# post-install script enables and starts every new service (the start fails
# with the templates, which define no zones). On a fresh installation on the
# router the service is disabled again; enable it with
# '/etc/init.d/shorewallng[6] enable' once the configuration is checked. An
# upgrade keeps the service's state; an image build keeps OpenWrt's default.
define Package/shorewallng/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || [ "$${PKG_UPGRADE}" = 1 ] || /etc/init.d/shorewallng disable
exit 0
endef

define Package/shorewallng6/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || [ "$${PKG_UPGRADE}" = 1 ] || /etc/init.d/shorewallng6 disable
exit 0
endef

$(eval $(call BuildPackage,shorewallng))
$(eval $(call BuildPackage,shorewallng6))

# USE_SOURCE_DIR disables OpenWrt's timestamp-based autorebuild, so source
# edits would go unnoticed. Always rerun the compile step instead; cargo's
# own incremental build makes this cheap when nothing changed.
$(STAMP_BUILT): FORCE
