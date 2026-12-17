# OpenWrt edits to the staged shorewallng.conf / shorewallng6.conf, applied in
# Package/*/install (the feed's 120-logfile.patch and 130-set-path.patch).
# A sed script rather than quilt patches: with USE_SOURCE_DIR, the build
# directory is a symlink to the source tree, so patches would edit it.
# The Makefile checks afterwards that every edit took effect. SUBSYSLOCK is
# empty in both templates, so the Makefile sets it (per product) itself.
s|^LOG_LEVEL="info"$|LOG_LEVEL="warn"|
s|^PATH="/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin:/usr/local/sbin"$|PATH="/usr/sbin:/usr/bin:/sbin:/bin"|
