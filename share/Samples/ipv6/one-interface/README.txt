For instructions on using this sample configuration, please see

https://shorewall.org/standalone.htm

When the firewall is stopped ('shorewallng6 stop', which 'systemctl stop
shorewallng6' also runs), it does not let everything through. This sample
sets ADMINISABSENTMINDED=Yes and has no stoppedrules entries, so a stopped
firewall accepts only the firewall host's own traffic, existing connections,
loopback traffic, link-local and multicast traffic and the ICMPv6 messages
that IPv6 needs; new SSH connections are dropped. The comment above
ADMINISABSENTMINDED in shorewallng6.conf has the details. To allow more
while the firewall is stopped, add entries to stoppedrules (see "man
shorewallng-stoppedrules").

    Shorewall Samples
    Copyright (C) 2006-2015 by the following authors:
	Thomas M. Eastep
	Paul D. Gear
	Cristian Rodriguez
	Francesca Smith

    This library is free software; you can redistribute it and/or
    modify it under the terms of the GNU Lesser General Public
    License as published by the Free Software Foundation; either
    version 2.1 of the License, or (at your option) any later version.

    This library is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
    Lesser General Public License for more details.

    You should have received a copy of the GNU Lesser General Public
    License along with this library; if not, write to the Free Software
    Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA
    02110-1301  USA
    Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors. Modified for shorewallng since 2026.

Sample files are licensed under the LGPL, please see the LICENSE file or
http://www.gnu.org/licenses/lgpl.html for more details.

