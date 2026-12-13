# OpenWrt edits to the staged shorewallng.conf / shorewallng6.conf, applied in
# Package/*/install (the feed's 120-logfile.patch and 130-set-path.patch).
# A sed script rather than quilt patches: with USE_SOURCE_DIR, the build
# directory is a symlink to the source tree, so patches would edit it.
# The Makefile checks afterwards that every edit took effect.
s|^LOG_LEVEL="info"$|LOG_LEVEL="warn"|
s|^SUBSYSLOCK=/var/lock/subsys/shorewall$|SUBSYSLOCK=/var/lock/shorewallng|
s|^SUBSYSLOCK=/var/lock/subsys/shorewall6$|SUBSYSLOCK=/var/lock/shorewallng6|
s|^PATH="/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin:/usr/local/sbin"$|PATH="/usr/sbin:/usr/bin:/sbin:/bin"|
