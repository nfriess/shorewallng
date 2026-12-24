#!/bin/sh
#
#     shorewallng: SysV init script for the IPv4 and the IPv6 firewall
#
#     Derived from Shorewall 5.2.9 (Shorewall/init.sh),
#     (c) 1999,2000,2001,2002,2003,2004,2005,2014 - Tom Eastep
#     (teastep@shorewall.net)
#     Modified for shorewallng since 2026.
#
#     This program is free software; you can redistribute it and/or modify
#     it under the terms of the GNU General Public License as published by the
#     Free Software Foundation, either version 2 of the license or, at your
#     option, any later version.
#
#     This program is distributed in the hope that it will be useful,
#     but WITHOUT ANY WARRANTY; without even the implied warranty of
#     MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
#     GNU General Public License for more details.
#
#     You should have received a copy of the GNU General Public License
#     along with this program; if not, see <http://www.gnu.org/licenses/>.
#
#     Installed as /etc/init.d/shorewallng. 'make install' installs a second
#     copy as /etc/init.d/shorewallng6, with PRODUCT and the LSB header below
#     changed for IPv6; PRODUCT selects the family (shorewallng6 is IPv6).
#     SBINDIR and SYSCONFDIR are also set by 'make install'.
#
#     Not enabled at installation: the firewall starts at boot only once
#     the script is enabled (update-rc.d shorewallng enable, or chkconfig).
#     Configure /etc/shorewallng (/etc/shorewallng6) and run
#     'shorewallng check' first.
#
#     Commands: start, stop, reload, force-reload, restart, status.
#
# chkconfig: 2345 25 90
# description: Packet filtering firewall (shorewallng)
#
### BEGIN INIT INFO
# Provides:          shorewallng
# Required-Start:    $local_fs $remote_fs $syslog $network
# Required-Stop:     $local_fs $remote_fs $syslog $network
# Should-Start:      $time $named
# Should-Stop:
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: shorewallng IPv4 firewall
# Description:       Starts and stops the shorewallng packet filtering
#                    firewall (nftables, or iptables).
### END INIT INFO

PRODUCT=shorewallng
SBINDIR=/usr/sbin
SYSCONFDIR=/etc/default

PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

# An unknown command or none: exit status 2 (LSB: invalid or excess
# arguments). The other commands exit with the status of the CLI.
usage() {
    echo "Usage: $0 start|stop|reload|force-reload|restart|status" >&2
    exit 2
}

# Removed but not purged: do nothing.
[ -x "$SBINDIR/$PRODUCT" ] || exit 0

# On Debian and Ubuntu this passes the command to systemctl when systemd is
# running, so that the systemd unit and this script agree on the state.
if [ -r /lib/lsb/init-functions ]; then
    . /lib/lsb/init-functions
fi

# Start-up options; the defaults file overrides them.
OPTIONS="--verbosity=0"
STARTOPTIONS=""
RESTARTOPTIONS=""
RELOADOPTIONS=""

# Every variable the defaults file sets is exported, as systemd's
# EnvironmentFile= does: the configuration can use it (for example
# WAN_HAS_IP=1 for ?if $WAN_HAS_IP; see shorewallng-params(5)).
if [ -r "$SYSCONFDIR/$PRODUCT" ]; then
    set -a
    . "$SYSCONFDIR/$PRODUCT"
    set +a
fi

# The option variables are deliberately unquoted: each holds a
# space-separated list of options.
case "$1" in
    start)
        exec "$SBINDIR/$PRODUCT" $OPTIONS start $STARTOPTIONS
        ;;
    stop)
        exec "$SBINDIR/$PRODUCT" $OPTIONS stop
        ;;
    reload|force-reload)
        exec "$SBINDIR/$PRODUCT" $OPTIONS reload $RELOADOPTIONS
        ;;
    restart)
        exec "$SBINDIR/$PRODUCT" $OPTIONS restart $RESTARTOPTIONS
        ;;
    status)
        exec "$SBINDIR/$PRODUCT" $OPTIONS status
        ;;
    *)
        usage
        ;;
esac
