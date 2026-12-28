# shorewallng

shorewallng is a firewall for Linux hosts and routers, for IPv4 and IPv6,
in one binary. You describe the network in a configuration directory:
zones, the interfaces and hosts that belong to them, policies between the
zones, rules, NAT, multiple providers, traffic shaping and the state of a
stopped firewall. shorewallng checks that configuration and compiles it
into a shell script that loads the whole ruleset in one step; its commands
then start, stop, reload and inspect the firewall, and change it while it
runs (blacklisting, temporary openings, dynamic zones). The ruleset is
written for nftables, loaded with `nft` into shorewallng's own table (see
"The nftables back end" below); with `BACKEND=iptables` it is an
`iptables-restore` / `ip6tables-restore` ruleset.

shorewallng started as a Rust port of Shorewall 5.2.9 and reads Shorewall
5.2 configurations after a few changes, which
[docs/MIGRATION.md](docs/MIGRATION.md) describes.

Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors. Licensed under
GPL-2.0-or-later (see COPYING); the sample configurations are under
LGPL-2.1-or-later, and 25 action files allow only version 2 of the GPL.
AUTHORS lists the authors and credits.

Documentation:

* this README: a quick start, what happens when a start fails, upgrading,
  versioning, the nftables back end, and reference material (commands, paths, dropped features, exit
  statuses, building and packaging);
* [docs/MIGRATION.md](docs/MIGRATION.md): moving a Shorewall configuration
  to shorewallng;
* [docs/DIFFERENCES.md](docs/DIFFERENCES.md): every difference from
  Shorewall 5.2.9;
* [CHANGELOG.md](CHANGELOG.md): the changes of each shorewallng version;
* the man pages in `docs/man` (`make man` renders them): shorewallng(8)
  for the commands, shorewallng.conf(5) for the options, and
  shorewallng-files(5) for the list of configuration files;
* for developers: [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) (the code)
  and [docs/TESTING.md](docs/TESTING.md) (the tests).

The Debian package installs this README, MIGRATION.md, DIFFERENCES.md and
CHANGELOG.md (compressed) in `/usr/share/doc/shorewallng/`.

## Quick start

Coming from Shorewall? Read [docs/MIGRATION.md](docs/MIGRATION.md) instead
of steps 2 and 3.

1. **Install.** On Debian or Ubuntu, build the packages (`make deb`, see
   "Debian packages" below) and install `shorewallng` (and `shorewallng6`
   for IPv6). Elsewhere, run `make install` (see "Installing"); for
   OpenWrt, see "OpenWrt packages". The firewall service is installed but
   neither enabled nor started.
2. **Copy a sample.** The samples are `one-interface` (a single host),
   `two-interfaces` (a router for a local network), `three-interfaces` (a
   router with a DMZ) and `Universal`. With the Debian package they are in
   `/usr/share/doc/shorewallng/examples/ipv4/` (IPv6:
   `/usr/share/doc/shorewallng6/examples/ipv6/`), with `make install` in
   `/usr/share/shorewallng/Samples/`:

       cp /usr/share/doc/shorewallng/examples/ipv4/two-interfaces/* /etc/shorewallng/

3. **Edit it.** In `/etc/shorewallng/interfaces`, set each `physical=` to
   the name of your interface (`ip link` lists them). Read the comments in
   the sample's files (`rules`, `policy`, `stoppedrules` where there is
   one); in the Universal sample, replace the example address that may use
   SSH.
4. **Check it:**

       shorewallng check

5. **Start it**, from the console, or over SSH with `safe-start`, which
   stops the firewall again unless you confirm within 60 seconds:

       shorewallng safe-start

6. **Enable the service**, so that the firewall starts at boot:

       systemctl enable --now shorewallng        # systemd
       update-rc.d shorewallng enable            # SysV init
       /etc/init.d/shorewallng enable            # OpenWrt

For IPv6, do the same with `shorewallng6` in `/etc/shorewallng6`. Read the
next section before you rely on the firewall.

## When a start fails

shorewallng **fails open**: until a start has succeeded, the host is not
filtered at all.

* At boot the service starts once the network is up (after
  `network-online.target` under systemd). Until the start has finished,
  traffic passes unfiltered.
* If the configuration does not compile (a mistake in a file, a typo in an
  option name, an option that a new version has removed), nothing is
  loaded. At boot the host then **stays unfiltered** until the
  configuration is fixed and the firewall is started. The init system
  shows the service as failed; the error is in the journal (`journalctl -u
  shorewallng`) or, under the SysV init script and OpenWrt, in the system
  log.
* If the configuration compiles but the generated script fails while it
  loads the rules, the script restores the configuration saved with
  `shorewallng save`, if there is one, and otherwise puts the firewall into
  its stopped state (`stoppedrules`).
* A `restart` or `reload` whose compile fails leaves the running firewall
  as it is.

This is deliberate: a remote machine that reboots with a broken
configuration stays reachable instead of locking its administrators out.
To protect a machine:

* Run `shorewallng check` before every change takes effect, and after
  every upgrade (next section).
* Make changes over the network with `shorewallng safe-restart` (or
  `shorewallng try <directory> <timeout>`): unless you confirm, the old
  configuration comes back.
* Keep a copy of the last configuration that worked.
* Consider allowing management access in `stoppedrules`, so that the
  stopped state (after `shorewallng stop`, `systemctl stop`, or a script
  that failed with nothing to restore) still lets you in. For example, SSH
  from 192.0.2.10 on `eth0` (the interface as named in the interfaces
  file):

      #ACTION   SOURCE              DEST                PROTO   DPORT   SPORT
      ACCEPT    eth0:192.0.2.10     $FW                 tcp     22
      ACCEPT    $FW                 eth0:192.0.2.10     tcp     -       22

  The second line lets the host answer. It is needed with
  `ADMINISABSENTMINDED=No`, where a stopped firewall accepts nothing that
  the host itself sends except loopback, DHCP and what `stoppedrules`
  allows; with `ADMINISABSENTMINDED=Yes` (the templates' and samples'
  setting) the host may send anything. See shorewallng-stoppedrules(5)
  and ADMINISABSENTMINDED in shorewallng.conf(5).

## Upgrading

A new version can remove options or make values stricter, and an option
that is no longer accepted is an error that stops the firewall from
starting (see the previous section). Upgrading the Debian packages does
not stop, start or restart the firewall. On OpenWrt, an upgrade runs
`start`: a running firewall is left as it is, but one that is not running
is started with the configuration as it is then (see "OpenWrt packages").
A running firewall keeps the rules it was started with until you restart
it. After every package upgrade, and before the next reboot or restart:

1. Run `shorewallng check` (and `shorewallng6 check`).
2. Fix what it reports. A removed option's message says what replaces it;
   delete the line. An unknown option's message suggests the option you
   probably meant.
3. Read the changes in [CHANGELOG.md](CHANGELOG.md) that concern your
   configuration.
4. If the firewall is running, load it with the new version:
   `shorewallng restart` (and `shorewallng6 restart`).

nftables is the default back end since 1.0.0 (see
[CHANGELOG.md](CHANGELOG.md)): a configuration without a
BACKEND setting that used to start an iptables firewall now compiles for
nftables, and `restart` refuses to run while the iptables rules are loaded.
To keep iptables, set `BACKEND=iptables` before step 1; to change to
nftables, follow section 15 of [docs/MIGRATION.md](docs/MIGRATION.md).

Commands that do not compile (`stop`, `clear`, `status`, `show`, ...)
only warn about removed and unknown options, so a removed or misspelled
option does not keep you from stopping or clearing the firewall.

**Upgrading from a version that used Shorewall's names.** The chain that
marks a started firewall is now `shorewallng` (`.kshorewallng` in the
nftables table; it was `shorewall` and `.kshorewall`), and other names in
the compiled script changed with it (see 1.0.0 in
[CHANGELOG.md](CHANGELOG.md)). The new version does not see
a firewall that the old version started: `status` reports it as not
started. Neither package stops the firewall on an upgrade, and on OpenWrt the upgrade runs
`start` by itself. So upgrade in this order:

1. With the old version, stop the firewall: `shorewallng stop` (and
   `shorewallng6 stop`). The stopped state (`stoppedrules`) applies until
   step 4.
2. If `shorewallng.conf` (`shorewallng6.conf`) sets SHOREWALL_SHELL, delete
   the line. It is renamed SHOREWALLNG_SHELL, which the old version does
   not know; add it back under the new name after step 3.
3. Install the new version. On OpenWrt, the upgrade starts the firewall
   with the new version.
4. Run `shorewallng check`, fix what it reports (a log tool that searches
   for "Shorewall:" needs a LOGFORMAT setting, see section 7 of
   [docs/MIGRATION.md](docs/MIGRATION.md)), then `shorewallng start` (and
   `shorewallng6 start`) where the firewall is not running yet.

If the new version was installed while the old firewall was running, run
`shorewallng start` (and `shorewallng6 start`): it loads the new rules in
place of the old ones.

## Versioning

shorewallng uses [Semantic Versioning](https://semver.org/): a version is
MAJOR.MINOR.PATCH, and [CHANGELOG.md](CHANGELOG.md) lists the changes of
each one.

* **A major version** (2.0.0) may make breaking changes. A breaking change
  is one that can make a working configuration, script or tool fail or
  behave differently after an upgrade: what a configuration file accepts or
  what it means; a removed or renamed option, command or command-line
  option; the exit statuses; the commands and state files of the compiled
  script (what user exits and other tools may call or read); and the
  format of the capabilities file.
* **A minor version** (1.1.0) adds features and may deprecate an option or
  a command. A deprecated option or command still works and warns; it is
  removed only in the next major version, never without a minor version
  that warned first.
* **A patch version** (1.0.1) fixes bugs and changes nothing else.

The configuration format of 1.0.0 is stable throughout 1.x: a
configuration that 1.0.0 accepts is accepted, and means the same, in every
1.x version. Moving from Shorewall is a one-time migration
([docs/MIGRATION.md](docs/MIGRATION.md)); after it, upgrades within a
major version need no change to the configuration. Messages, the
formatting of `show` and `dump` output and the text of the compiled script
are not part of this promise.

## The nftables back end

nftables is the default back end: `BACKEND=nftables` in `shorewallng.conf`
(`shorewallng6.conf`), or no setting, selects it; `BACKEND=iptables` selects
the iptables one. The configuration files are the same, and so are the
commands:

* The script loads the ruleset with `nft` (NFT, or `nft` in PATH) into
  `table ip shorewallng` (`table ip6 shorewallng` for IPv6) in one
  transaction, which also deletes the other `ip` and `arp` tables (`ip6`
  for IPv6) whichever program made them; `inet`, `bridge` and `netdev`
  tables and the other family's are never touched. A ruleset that nft
  refuses changes nothing, and the error names the configuration line of
  each refused rule. The entries of the arprules file go into `table arp
  shorewallng`.
* No iptables, ipset or arptables program is needed by any command;
  IPTABLES, IP6TABLES, ARPTABLES and IPSET are ignored, with a warning. The
  reports (`show`, `dump`, `status`) print nft's listings of the table,
  `reset` resets its counters, and the dynamic commands (`drop`,
  `blacklist`, `open`, `add`, `iptrace`, ...) change the table with nft.
  `save` writes `<file>-nft` with `nft list table`; `restore` loads it.
* Sets are named sets of shorewallng's table, declared in the `sets` file
  (shorewallng-sets(5)), not ipsets.
* Raw iptables text (after `;;`, in `IPTABLES(...)`) is translated to
  nftables; nftables text can be given after `;;nft` and in `NFT(...)`.
* Features that nftables cannot express (the SWITCH column, bport zones,
  ACCOUNT, TARPIT, `TTL(+n)`, `CT --timeout`, the hit count of the recent
  match, IPsec `mode=`/`proto=`/`strict`, ...) are compile errors that
  name the line and say to use BACKEND=iptables.
* The capabilities cover both back ends: the probe also runs `nft
  --check` (which loads nothing), and a capabilities file written by an
  older version must be written again for this back end.

To change the back end, run `shorewallng clear` with the old setting first:
the commands that load a ruleset refuse to run while the other back end's
rules are loaded. Disable other programs that load `ip`, `arp` or `ip6`
tables (Debian's `nftables.service`) and OpenWrt's firewall4. Section 15 of
[docs/MIGRATION.md](docs/MIGRATION.md) is the step-by-step guide; every
difference is in [docs/DIFFERENCES.md](docs/DIFFERENCES.md), and
shorewallng.conf(5) (BACKEND) describes the back end in full.

## Migrating from Shorewall

See [docs/MIGRATION.md](docs/MIGRATION.md).

# Reference

## Usage

    shorewallng [global-options] <command> [command-options] [arguments]
    shorewallng6 ...            (the same, IPv6 by default)

The man pages (`docs/man`, built with `make man`) describe the commands
(shorewallng(8); shorewallng6(8) is the same page), the options
(shorewallng.conf(5)) and each configuration file (shorewallng-<file>(5),
for example shorewallng-rules(5)); shorewallng-files(5) lists them all.

The commands:

| Command | What it does |
|---------|--------------|
| `compile` `[options] [[directory] output-file]` | Compile a configuration (below) |
| `check` `[options] [-r\|--preview] [directory]` | Check a configuration; `-r` prints the ruleset |
| `version [-a]` | The version (`--version` and `-V` print the same); `-a` also says how `$VARDIR/firewall` was compiled (root only) |
| `help` | The command summary, rendered from the option table: the global options, the commands, and the `compile`/`check` options (`compile --help` prints that part) |
| `ipcalc { address/vlsm \| address netmask }` | IPv4 netmask, network and broadcast addresses |
| `iprange address-address` | The networks that make up an IPv4 address range |
| `ipdecimal { address \| integer }` | Convert between dotted-quad and decimal |
| `show` / `list` / `ls` `vardir` | The state directory (VARDIR) |
| `show rc [directory]` | The `--rc` file, or the built-in installation paths |
| `show [-f] config` | CONFIG_PATH, VARDIR and the installation directories |
| `show [-f] capabilities` | Probe the kernel (root); `-f` writes a capabilities file |
| `start [-f] [-p] [-c] [-C] [directory]` | Compile (unless AUTOMAKE finds `$VARDIR/firewall` up to date) and start |
| `restart` / `reload` `[-n] [-p] [-f] [-c] [-C] [directory]` | Compile (or, with `-f` or an up-to-date AUTOMAKE, reuse `$VARDIR/firewall`) and restart or reload |
| `stop`, `clear` | Stop (stoppedrules) or open the firewall completely |
| `reset [chain ...]` | Reset packet and byte counters |
| `status [-i]` | Running or stopped (exit status 0, 3 or 4), the state, and with `-i` the optional interfaces |
| `save [-C] [file]` | Save the running ruleset (and, per SAVE_ARPTABLES/SAVE_IPSETS, arptables and ipsets) to `$VARDIR/<file>` (RESTOREFILE, default `restore`) |
| `restore [-n] [-p] [-C] [file]` | Restore a saved configuration |
| `forget [file]` | Remove a saved configuration |
| `savesets` | Save the ipset contents to `$VARDIR/ipsets.save` |
| `enable`, `disable`, `reenable` `<interface>` | Enable or disable an optional interface or provider |
| `run <command> [args]`, `call <function> [args]` | Run a command or a function of the generated script |
| `try <directory> [timeout]` | Start or reload with another configuration; with a timeout (`10s`, `5m`, `1h`) go back to the old one afterwards |
| `safe-start`, `safe-restart`, `safe-reload` `[-t timeout] [directory]` | Start/restart/reload, then ask for confirmation (default 60 s); without a `y` the old configuration comes back (exit status 1) |
| `show [-x] [-t table] [-b] [-l] [chain ...]` | List a table (default filter) or chains; `-b` only the used rules, `-l` rule numbers |
| `show [-x] {filter\|nat\|mangle\|raw}`, `show [-t table] chain <chain> ...` | One table; named chains |
| `show actions`, `show action <name>`, `show macros`, `show macro <name>` | The actions (actions.std and actions) and macros, or one of their files |
| `show {bl\|blacklists}`, `show dynamic [zone]` | The dynamic blacklist (ipset or chain) |
| `show {classifiers\|filters}`, `show tc [device]` | tc filters; qdiscs and classes per device |
| `show connections [filter]`, `show ipsec`, `show ip`, `show routing` | Conntrack table, SPD/SAD, addresses, rules and routes per table |
| `show {event [name ...]\|events}` | Events (xt_recent lists) and their age |
| `show [-m] log [regex]` | The last packet log messages (all matching ones with a regex) |
| `show ipa`, `show nfacct`, `show opens`, `show arptables` | Per-IP accounting, NF accounting objects, `open` rules, arptables |
| `show zones`, `show policies`, `show marks`, `show saves` | From VARDIR and the saved snapshots |
| `dump [-x] [-l] [-m]` | Everything above for a problem report (dumpfilter applied) |
| `hits [-t]` | Log hit counts by address, port and date (IPv4 only, `-t` today) |
| `logwatch [-m] [interval]` | The `show log` screen, refreshed every interval (default 30 s; negative: wait for a key) |
| `drop`, `logdrop`, `reject`, `logreject` `[from\|to] address ...` | Blacklist addresses or ranges (`a-b`) in the `dynamic` chain (DYNAMIC_BLACKLIST=Yes) |
| `blacklist[!] address [ipset options]` | Add to the DYNAMIC_BLACKLIST ipset with its timeout (`blacklist!`: permanently) |
| `allow [from\|to] address ...` | Remove dynamic blacklist entries (chain and ipset) |
| `open source dest [proto [port[,port...]]]`, `close source dest [proto [port]]`, `close number` | Temporarily accept connections (rules at the top of the `dynamic` chain; see `show opens`) |
| `add`, `delete` `interface[:host,...] ... zone`, `add`, `delete` `ipset host ...` | Change the hosts of a dynamic zone (`interface\|host` for IPv6) |
| `iptrace`, `noiptrace` `iptables-match` | Add or remove raw-table TRACE rules (PREROUTING and OUTPUT) |

The lifecycle commands need root. They compile in-process to `$VARDIR/.start`,
`.restart` or `.reload` and run that script (`$SHOREWALLNG_SHELL <script>
-[ntpc]V <VERBOSITY> -R <RESTOREFILE> <command>`, VARDIR exported, the
configuration's PATH); a script that has started the firewall copies itself
to `$VARDIR/firewall`. AUTOMAKE (Yes, a depth 1-99 or Recursive)
skips the compile when no file in the configuration directories is newer than
`$VARDIR/firewall` and every environment variable that its compile read still
has the same value (never when the configuration runs shell code at compile
time). They take the lock unless `-N` is given. Whether the
firewall starts at boot is decided by the init system alone (the Debian
packages install the service without enabling it; OpenWrt enables a new
package's service, see "OpenWrt packages"); there is no STARTUP_ENABLED
option.
`-p` (purge the conntrack table) needs the `conntrack` utility. For the exit
statuses see "Exit statuses" below.

The reporting commands run the system tools (iptables,
`ip`, `tc`, `ipset`, `conntrack`, `arptables`, `nfacct`, `iptaccount`, `ss`
or `netstat`, `lsmod`, ...), found in the configuration's PATH; a form whose
tool is missing says so and shows nothing else. With BACKEND=nftables they
read shorewallng's table with `nft` instead of iptables, ipset and
arptables. They need
root except `show` ip, routing, saves, actions, action, macros, macro, vardir,
rc and config.
The log commands (`show log`, `dump`, `hits`, `logwatch`) find the packet
log themselves and name it in their heading: the systemd journal
(`journalctl -k`) when `/run/systemd/journal` exists and `journalctl` is
installed; otherwise `logread` (BusyBox, OpenWrt) when syslogd keeps a
circular buffer (`syslogd -C`, OpenWrt's `logd`); otherwise the first
readable file of `/var/log/kern.log`, `/var/log/messages` and
`/var/log/syslog`; otherwise `logread` if it is installed. `--log-file=PATH`
reads another file instead, such as ulogd's with NFLOG; when nothing is
found, the error names that option.
Output goes through the pager named by the PAGER environment variable only
when PAGER is set, standard output is a terminal and `-p` is not given, for
the long listings (tables, chains, log, connections, dump, ...).
PAGER is split on whitespace (`PAGER="less -R"`; quotes are not
interpreted) and the program is looked up in PATH. Without PAGER there is no
pager. shorewallng.conf has no PAGER option, and DEFAULT_PAGER in an `--rc`
file is not read.

The dynamic commands need root and take the lock (unless `-N`). drop,
logdrop, reject and logreject need a running firewall compiled with
DYNAMIC_BLACKLIST=Yes (or `ipset,...`, which also creates the chain);
blacklist needs the ipset form of DYNAMIC_BLACKLIST and honours its
`timeout=`, `log` (logger) and `disconnect`/`src-dst` (conntrack) options;
open and close need a running firewall with the `dynamic` chain; add and
delete need a running firewall and `ipset`. A missing `ipset` or `conntrack`
is a clear error ("The ipset utility cannot be located", "The 'disconnect'
option requires that the conntrack utility be installed"). drop, logdrop,
reject, logreject and blacklist exit 1 when a rule or set member cannot be
added (the tool's message is shown), and so do open and close on failure;
allow exits 0 when an address was not blacklisted (a warning);
iptrace/noiptrace exit with the status of the first ip[6]tables run that
fails (see "Exit statuses").
`ipcalc`, `iprange` and `ipdecimal` are IPv4 only.

Global options come before the command, single-letter ones may be clustered
(`-vvT`), and an option's value may be attached (`-c/etc/fw`, `-c=/etc/fw`,
`--rc=FILE`) or be the next argument; `--` ends the options: `-4`, `-6`,
`--family=4|6`, `-q`, `-v`, `--verbosity=N` (run at VERBOSITY N: -1, 0, 1
or 2), `-t` (timestamps), `-T` (trace the generated script), `-D` (debug
iptables commands), `-N`/`--nolock` (don't take the lock), `-x` (exact
counters), `-n` (no routing changes), `-f` (fast restore), `-p` (no pager),
`-c <directory>` (configuration directory), `--rc=FILE` and
`--share-dir=DIR`, `-h`/`--help` and `-V`/`--version`; `-V` and
`--version` print the bare version, as the `version` command does.
`-t`, `-T`, `-D`, `-N`, `-x`, `-n`, `-f` and `-p` do nothing for `compile`
and `check` and are usage errors with them.

`compile` and `check` options: `-4`/`-6`/`--family=4|6`, `-c DIR`,
`-v`/`--verbose`, `-q`/`--quiet`, `--config-path=PATH`, `--test`
(deterministic output, no timestamps or versions), `--rc=FILE`,
`--share-dir=DIR`, `--capabilities=FILE`, and (check) `-r`/`--preview`. They may also be given before the command.
Without an output file, `compile` writes `$VARDIR/firewall`; `check` only
verifies the configuration.

Without a capabilities file (in the configuration directory or given with
`--capabilities`), the compiler probes the running kernel with iptables
commands. Probing needs root (it creates and removes
scratch chains named `fooX<pid>` and `foo1X<pid>`, and a scratch ipset and
nfacct object `fooX<pid>`); otherwise supply a capabilities file. A
capability that a capabilities file does not list (one written by an older
version) is probed the same way when the configuration first needs it, if
the compiler runs as root; otherwise it is taken as absent. Probing waits up
to 10 seconds for the xtables lock (see "Capability probing" in
[docs/DIFFERENCES.md](docs/DIFFERENCES.md)). The probe also finds the
nftables capabilities (`NFT_AVAILABLE`, ...) with `nft --check`, which
loads nothing, whatever BACKEND says; with BACKEND=nftables the iptables
part may be empty (no iptables program).

The family defaults to IPv6 when the binary is invoked as `shorewallng6` (the
basename of argv[0]); an explicit `-4`/`-6` always wins.

## Installed paths

| What | IPv4 | IPv6 |
|------|------|------|
| Binary | /usr/sbin/shorewallng | /usr/sbin/shorewallng6 (symlink) |
| Configuration | /etc/shorewallng/ (`shorewallng.conf`) | /etc/shorewallng6/ (`shorewallng6.conf`) |
| Shared assets | /usr/share/shorewallng/ | same tree |
| State / script | /var/lib/shorewallng/ | /var/lib/shorewallng6/ |
| systemd unit | shorewallng.service | shorewallng6.service |
| SysV init script | /etc/init.d/shorewallng | /etc/init.d/shorewallng6 |
| Service options | /etc/default/shorewallng | /etc/default/shorewallng6 |
| Start-up output | the journal (`journalctl -u shorewallng`) | the journal (`journalctl -u shorewallng6`) |

With the cargo feature `openwrt` the state directories are
`/lib/shorewallng` and `/lib/shorewallng6`. No rc file is installed or
read by default; `--rc FILE` (a file of `NAME=value` lines: `CONFDIR`,
`SHAREDIR`, `VARLIB` or `VARDIR`; other settings are ignored) overrides
these paths. A
`vardir` file in the configuration directory (`VARDIR=/tmp/state/shorewallng`,
as the OpenWrt package installs) moves the state directory; it wins
over VARLIB or VARDIR in an `--rc` file (it may refer to them as
`$VARLIB`/`$VARDIR`). The lifecycle commands create VARDIR if it is missing.

The CLI and the generated script share a lock, `$VARDIR/lock` (LOCKFILE,
MUTEX_TIMEOUT): a PID file, or flock(2) where `lock` in PATH is a busybox symbolic link (OpenWrt).
`start`, `restart`, `reload`, `try` and `safe-*` take it before they compile
into `$VARDIR` and hold it until the script has run. If the lock cannot be
taken within MUTEX_TIMEOUT seconds, the command fails with "Can't lock
<file>" (exit status 1). The generated script takes the lock itself for
`enable`, `disable`, `reenable`, `up` and `down`; when it cannot, it fails
(exit status 2, which the CLI reports as 1), logs "Can't lock <file>" to
the system log and leaves the firewall as it is. A command killed by SIGINT, SIGTERM or SIGHUP, or
stopped by an internal error (exit status 70), removes the PID lock file
it holds, and only if it is still its own.

The `postcompile` user exit runs during the compile, so with these
commands it runs while the lock is held. A `postcompile` that runs a
`shorewallng` command that takes the lock waits for MUTEX_TIMEOUT seconds
and then fails with "Can't lock <file>". Give that command `-N`
(`--nolock`).

## Dropped features

These features of Shorewall 5.2 are not in shorewallng. The other
differences from Shorewall 5.2.9 are in
[docs/DIFFERENCES.md](docs/DIFFERENCES.md).

Each dropped feature stops the compile with an error that names the feature.
A removed `shorewallng.conf` option is an error, with what replaces it, for
the commands that compile (`check`, `compile`, `start`, `restart`,
`reload`, `try`, `safe-*`); the other commands (`stop`, `clear`, `status`,
`show`, `dump`, `logwatch`, ...) show it as a warning and go on. The same
holds for a name that is not an option at all (see "Unknown names in
shorewallng.conf are errors" in [docs/DIFFERENCES.md](docs/DIFFERENCES.md)).

| Feature | New behaviour | What to do instead |
|---------|---------------|--------------------|
| Embedded Perl (`?BEGIN PERL`, `?PERL`, the Perl `compile` and `initdone` user exits) | Error: embedded Perl is no longer supported | Use shell (`?BEGIN SHELL`), or rewrite as plain configuration. Preprocessor expressions are limited to the grammar in "Preprocessor expressions" of docs/DIFFERENCES.md. |
| `--update` and all conversions | Error | Convert with Shorewall 5.2 first |
| Legacy files `masq`, `tcrules`, `blacklist`, `routestopped`, `notrack`, `tos` | Error if present | Convert with Shorewall 5.2 first (`snat`, `mangle`, `blrules`, `stoppedrules`, `conntrack`) |
| Eliminated options `LOGRATE`, `LOGBURST`, `EXPORTPARAMS`, `LEGACY_FASTSTART`, `IPSECFILE`, `WIDE_TC_MARKS`, `HIGH_ROUTE_MARKS`, `BLACKLISTNEWONLY`, `CHAIN_SCRIPTS`, `MODULE_SUFFIX`, `MAPOLDACTIONS`, `INLINE_MATCHES`, `LOAD_HELPERS_ONLY` | Error naming the option and what replaces it | Remove the option (LOGRATE and LOGBURST: LOGLIMIT; WIDE_TC_MARKS and HIGH_ROUTE_MARKS: TC_BITS, MASK_BITS, PROVIDER_BITS, PROVIDER_OFFSET; BLACKLISTNEWONLY: BLACKLIST) |
| Deprecated option `LEGACY_RESTART` | Error | `RESTART=restart` or `RESTART=reload` |
| Renamed-option aliases `AUTO_COMMENT`, `BLACKLIST_LOGLEVEL` | Error naming the new option | Use the new name (`AUTOCOMMENT`, `BLACKLIST_LOG_LEVEL`) |
| `STARTUP_ENABLED` | Error | Delete the line. The init system decides whether the firewall starts at boot (`systemctl enable shorewallng`, `update-rc.d shorewallng enable`, `/etc/init.d/shorewallng enable` on OpenWrt); the Debian packages install the service without enabling it, OpenWrt enables it at installation (see "OpenWrt packages") |
| `PAGER` | Error | Delete the line; set PAGER in the environment |
| `PERL`, `PERL_HASH_SEED`, `SHOREWALL_COMPILER` | Error | Delete the line: shorewallng does not use Perl and has one compiler |
| `RSH_COMMAND`, `RCP_COMMAND`, `FIREWALL` | Error | Delete the line: the remote commands are not supported |
| `PKTTYPE`, `FAST_STOP` | Error | Delete the line (Shorewall 5.2.9 ignored them too) |
| `LOGFILE` | Error | Delete the line. The log commands find the packet log themselves (the journal, `logread`, or `/var/log/kern.log`, `messages` or `syslog`); give `--log-file=PATH` for another file |
| `STARTUP_LOG`, `LOG_VERBOSITY` | Error | Delete the lines. The init system keeps the start-up output (`journalctl -u shorewallng`); when standard error is neither a terminal nor the journal, the errors of `start`, `restart` and `reload` also go to the system log |
| `DISABLE_IPV6` | Error | Delete the line. To disable IPv6, set the sysctl `net.ipv6.conf.all.disable_ipv6=1`, or start shorewallng6 with a configuration whose policies drop |
| `DELAYBLACKLISTLOAD`, `DYNAMIC_ZONES`, `RFC1918_STRICT`, `USE_ACTIONS` | Error | Delete the line. Shorewall 5.2.9 accepted them but ignored every setting other than the default (DELAYBLACKLISTLOAD=No, DYNAMIC_ZONES=No, RFC1918_STRICT=No, USE_ACTIONS=Yes) with a warning; for dynamic zones use the `dynamic_shared` zone option and the `add` and `delete` commands |
| ULOG logging | Error | Use NFLOG |
| `RFC1918_LOG_LEVEL` / `norfc1918` | Error | Use `rfc1918` handling in the interface or blrules |
| Old-kernel / old-iptables workarounds (`OLD_CONNTRACK_MATCH`, `OLD_IPSET_MATCH`, `OLD_HL_MATCH`, `OLD_IPP2P_MATCH`, non-KLUDGEFREE paths, pre-3.x kernel branches) | Capabilities ignored; only the modern syntax is emitted | Nothing |
| `deprecated/` directory in `CONFIG_PATH` | Removed | Nothing |
| Compiling for export (`-e`/`--export`, Shorewall-lite), the `export` command, `-e` as a global option | Error: export is not supported in shorewallng (a usage error, exit status 2) | Install shorewallng on the target system and compile there |
| `remote-start`, `remote-restart`, `remote-reload`, `remote-getrc`, `remote-getcaps` | Error: "not supported in shorewallng; run shorewallng on the target system" (a usage error, exit status 2) | Run shorewallng on the target system |
| `-l` (Shorewall Lite) as a global option | Not an option: an error, before any command | Nothing |
| A shorewallrc file | Not installed or read by default | `--rc FILE` if the paths must change |

## Exit statuses

The CLI's exit statuses follow the GNU convention.

| Status | Meaning |
|--------|---------|
| 0 | Success |
| 1 | The command failed: a compile error; a failed compile or generated script inside any command but `run` and `call`; a `safe-*` whose new configuration was not accepted; a lock that cannot be taken; a file or directory that does not exist (also the `-c` directory); a command that must be run by root; an invalid `shorewallng.conf` setting; any other run-time error |
| 2 | Usage error: no command; an invalid command or option; a missing or invalid option value (`--family=5`, `show -t bogus`, `safe-start -t 10`); a missing, extra or malformed argument; options that may not be combined (the global `-t` with `compile`/`check`); the removed and replaced forms (see "Command-line changes" in docs/DIFFERENCES.md) |
| 70 | Internal error, a bug in shorewallng (`EX_SOFTWARE` in `sysexits.h`): the CLI or the compiler prints "ERROR: internal error: <message> at <source file>:<line> (please report)", removes the PID lock file it holds and the capability probe's scratch objects (the chains `fooX<pid>` and `foo1X<pid>`, the ipset and the nfacct object `fooX<pid>`), and exits. Please report it with that message |

These are not errors and are passed on as they are: `status` exits 0
(running), 3 (stopped or cleared) or 4 (unknown); `run` and `call` exit
with the status of the command or function (1 when `$VARDIR/firewall` does
not exist); `iptrace`/`noiptrace` exit with the status of the first
ip[6]tables run that fails. shorewallng(8) has the statuses of each
command under EXIT STATUS.

A usage error prints its message, and where it helps the usage text, on
standard error; `help`, `--help` and `-h` print the usage text on standard
output. The SysV init script (`/etc/init.d/shorewallng`) exits 2 for a
command it does not know, and otherwise with the status of the CLI.

## Building and installing

The Makefile uses Ubuntu 24.04's versioned Rust toolchain (packages
`rustc-1.91` and `cargo-1.91`; `rust-1.91-clippy` for `make clippy`).
Use `make CARGO=cargo` to build with another toolchain (MSRV 1.85).

    make build      # cargo build
    make test       # the test suites that need no root (docs/TESTING.md)
    make golden     # only the golden test (docs/TESTING.md)
    make clippy     # lints (rust-1.91-clippy); must exit 0
    make man        # render the man pages (docs/man/*.xml, DocBook) into
                    # target/man with xsltproc and the docbook-xsl manpages
                    # stylesheet (packages xsltproc, docbook-xsl,
                    # docbook-xml; offline); any xmllint or xsltproc
                    # message fails the build
    make install    # release build, installed per "Installed paths"
                    # (see "Installing" below)
    make uninstall  # remove what `make install` installed (same variables)
    make deb        # build the Ubuntu 24.04 .deb packages into target/deb
                    # (see "Debian packages" below)
    make openwrt    # build the OpenWrt .apk packages (see "OpenWrt packages"
                    # below)

The tests, their tiers and the opt-in targets (`make test-kernel`, `make
test-packets`, `make test-nft`, `make golden-update`) are described in
[docs/TESTING.md](docs/TESTING.md); the code in
[docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).

### Installing

`make install` builds the release binary and installs it. It honours DESTDIR
(staging, no root needed), PREFIX, SBINDIR, SHAREDIR and CONFDIR.
`/etc/shorewallng[6]` get the default (empty) templates, mode 0755/0644, only
if they do not exist yet. These parts are optional; each is skipped when its
variable is empty, which is the default:

| Variable | Example | Installs |
|----------|---------|----------|
| MANDIR | /usr/share/man | the man pages into MANDIR/man5 and man8. They are rendered first (`make man`) when target/man is missing or older than docs/man or Cargo.toml. |
| SERVICEDIR | /usr/lib/systemd/system | shorewallng.service and shorewallng6.service (pkg/) |
| INITDIR | /etc/init.d | the SysV init scripts shorewallng and shorewallng6, both from pkg/init.sh |
| SYSCONFDIR | /etc/default | the defaults files shorewallng and shorewallng6 (pkg/default: OPTIONS, STARTOPTIONS, RESTARTOPTIONS, RELOADOPTIONS, STOPOPTIONS), only if they do not exist yet |

The units and init scripts are written with SBINDIR and the defaults
directory (SYSCONFDIR, or /etc/default) substituted. A Debian-style install:

    make install MANDIR=/usr/share/man SERVICEDIR=/usr/lib/systemd/system \
        INITDIR=/etc/init.d SYSCONFDIR=/etc/default

`make install` never enables or starts anything. Configure the firewall,
check it with `shorewallng check`, and then enable the service
(`systemctl enable --now shorewallng`).

`make uninstall` with the same variables removes the binary, the symbolic
link, the shared tree, the man pages, units and init scripts (and, given
LOGROTATEDIR, the logrotate file that earlier versions installed).
It keeps the configuration directories, the defaults files and
/var/lib/shorewallng[6]. Stop and disable the services first.

The systemd units are `Type=oneshot`,
`RemainAfterExit=yes`, `EnvironmentFile=-/etc/default/shorewallng[6]`, started
after network-online.target and nftables.service (whose `flush ruleset`
would otherwise delete shorewallng's table at boot; shorewallng6 also after
shorewallng), and conflicting with iptables.service/ip6tables.service and
firewalld.service.
`systemctl stop` runs `shorewallng stop` (the stopped state, from
stoppedrules), not `clear`. They are wanted by multi-user.target. The init
script reads the same defaults file and, on
Debian and Ubuntu, hands the command to systemctl when systemd is running.

`systemd-analyze verify` needs the programs at their installed paths. To
verify a DESTDIR install, verify against a scratch root that holds the
DESTDIR tree plus a copy of the host's units:

    cp -a "$DESTDIR"/. root/ && cp -a --update=none /usr/lib/systemd/system/. root/usr/lib/systemd/system/
    MANPATH="$DESTDIR"/usr/share/man systemd-analyze verify --root=root \
        root/usr/lib/systemd/system/shorewallng.service root/usr/lib/systemd/system/shorewallng6.service

### Debian packages

`make deb` builds `shorewallng_<version>_<arch>.deb` and
`shorewallng6_<version>_all.deb` for Ubuntu 24.04 in `target/deb/`:

1. It checks that `pkg/deb/changelog` has the Cargo.toml version.
2. It copies the source into `target/deb/shorewallng-<version>/`, without
   `target/`, `largetest/` or the OpenWrt build state, and with `pkg/deb`
   as `debian/`. The repository itself never has a `debian/` directory.
3. It vendors the crates into that tree with `cargo vendor --offline`, from
   the local cargo registry (run a normal build once first), and writes the
   matching `.cargo/config.toml`.
4. It runs `dpkg-buildpackage -us -uc -b -rfakeroot` as a normal user, with
   the full build-dependency check.

Build dependencies: debhelper (compat 13), cargo-1.91, rustc-1.91, xsltproc,
docbook-xsl, docbook-xml and libxml2-utils (xmllint), plus dpkg-dev and
fakeroot. `debian/rules` builds with `CARGO ?= cargo-1.91`, `--locked
--offline` and a private CARGO_HOME. It runs `make test` (skipped with
`DEB_BUILD_OPTIONS=nocheck`), and installs with `make install
DESTDIR=debian/tmp` and the Debian paths above. Check the result with
`lintian target/deb/*.changes`.

| Package | Contents |
|---------|----------|
| shorewallng (arch) | /usr/sbin/shorewallng, /usr/share/shorewallng, /etc/shorewallng, /etc/default/shorewallng, /etc/init.d/shorewallng, shorewallng.service, all the man pages except the shorewallng6(8) link, README.md, MIGRATION.md, DIFFERENCES.md, README.Debian and the IPv4 samples in /usr/share/doc/shorewallng/examples. Depends on nftables and iproute2; recommends conntrack and iptables (for BACKEND=iptables); suggests ipset, arptables and ebtables. |
| shorewallng6 (all) | the /usr/sbin/shorewallng6 and shorewallng6(8) links, /etc/shorewallng6, /etc/default/shorewallng6, /etc/init.d/shorewallng6, shorewallng6.service and the IPv6 samples. Depends on shorewallng of the same version. |

The services are installed but neither enabled nor started
(`dh_installsystemd --no-enable --no-start --no-stop-on-upgrade`,
`dh_installinit --no-enable --no-start`), so a sample or empty
configuration cannot lock you out; README.Debian explains how to configure
and enable them. An upgrade neither stops nor restarts a running firewall
(see "Upgrading"). Removing the package does not stop the firewall; purging
removes /var/lib/shorewallng[6].
shorewallng does not conflict with the shorewall
packages (different names and paths), but do not run both at once.

### OpenWrt packages

The OpenWrt package is in `pkg/openwrt/`. An OpenWrt SDK next to this
repository (`../openwrt`) builds it through a symbolic link,
`package/shorewallng` -> `../../shorewallng/pkg/openwrt`. One Makefile
builds two packages from this source tree with `USE_SOURCE_DIR`, using the
SDK's own Rust toolchain and the cargo feature `openwrt`:

    make openwrt    # make -C ../openwrt package/shorewallng/compile

The `.apk` files are written to the SDK's `bin/packages/<arch>/base/`.
The Makefile builds with OpenWrt 25.12 SDKs, whose Rust is in the packages
feed, and with snapshot SDKs, which have Rust in OpenWrt itself and need
its package `libstd-rust`.
OpenWrt 25.12 uses apk v3 packages, which are not tar files: list one with
`staging_dir/host/bin/apk adbdump FILE` in the SDK.

| Package | Contents |
|---------|----------|
| shorewallng | /usr/sbin/shorewallng; /usr/share/shorewallng (the share tree without Samples, plus wait4ifup); /etc/shorewallng (templates, `vardir`); /etc/init.d/shorewallng (procd, START=50); /etc/hotplug.d/iface/05-shorewallng. Depends on ip and the core of nftables: nftables-json, kmod-nft-core, kmod-nft-nat, kmod-nft-fib and kmod-nf-log. With a snapshot SDK it also depends on libstd-rust (the Rust standard library, linked dynamically). The modules of the other features are optional; the package description lists them, and a compile that needs a missing one fails with an error that names the package. The iptables back end's packages are optional too (listed in the description). |
| shorewallng6 | the /usr/sbin/shorewallng6 link; /etc/shorewallng6; /etc/init.d/shorewallng6; /etc/hotplug.d/iface/05-shorewallng6. Depends on shorewallng and IPv6 support. |

About the packages:

* No man pages or other documentation, to save space.
* The binary is built with the release profile of `Cargo.toml`, like the
  other builds (it aborts on a panic and has no overflow checks), and
  without unwind tables. Built with a snapshot SDK, it aborts on a panic
  at once, without the panic hook's report or exit status 70.
* `/etc/shorewallng[6]` are conffiles. Their `shorewallng[6].conf` has the
  OpenWrt settings: `LOG_LEVEL="warn"`, `SUBSYSLOCK=/var/lock/shorewallng[6]`
  and `PATH="/usr/sbin:/usr/bin:/sbin:/bin"`. They are applied at package
  time with sed (`files/openwrt-conf.sed`, and the SUBSYSLOCK edit in the
  package Makefile), not as patches.
* VARDIR is on tmpfs and separate per family: the `vardir` files set
  `/tmp/state/shorewallng` and `/tmp/state/shorewallng6`. (Without them the
  `openwrt` build would use `/lib/shorewallng[6]`.)
* The hotplug scripts run `shorewallng[6] start` when `lan` comes up, if
  the service is enabled, and `shorewallng[6] enable|disable "$DEVICE"` for
  `wan*` interfaces.
* The packages have no install scripts of their own; OpenWrt's standard
  post-install script applies (see below).
* The init scripts accept OPTIONS, STARTOPTIONS, STOPOPTIONS and
  RESTARTOPTIONS.
* The firewall uses nftables (the default back end), so the iptables
  packages are not needed. firewall4's `table inet fw4` is never deleted
  and would filter the traffic as well: disable firewall4
  (`/etc/init.d/firewall disable` and `/etc/init.d/firewall stop`).

**Installing and upgrading.** The packages' own scripts never start or
enable the firewall, but OpenWrt's standard post-install script
(`default_postinst`) does, and the packages leave it alone:

* A fresh installation enables the service and starts it. With the
  shipped templates, which define no zone but `fw`, that start fails when
  it compiles (`ERROR: No IP zones defined`, and `ERROR:shorewallng start
  failed` in the system log): no rules are loaded and the rules already in
  place are left as they were. The service stays enabled, so it starts
  again at every boot and whenever `lan` comes up, and from then on it
  loads whatever configuration `/etc/shorewallng` holds.
* An upgrade runs `start` only; it does not enable the service. A running
  firewall reports that it is already running and keeps its rules
  (`shorewallng restart` loads the new version). A firewall that is not
  running is started with the configuration as it is then.
* An image build enables the service.

So check the configuration (`shorewallng check`) before every upgrade.
After a fresh installation, the firewall starts at the next boot or `lan`
event once `/etc/shorewallng` holds a configuration that compiles; if you
will not be ready by then, disable the service straight after installing
(with the templates, the start at installation failed, so there is nothing
to stop):

    /etc/init.d/shorewallng disable    # and /etc/init.d/shorewallng6 disable

Then configure the firewall, check it with `shorewallng check`, and enable
the service again (`/etc/init.d/shorewallng enable`, and the same for
`shorewallng6`); it then starts at boot and when `lan` comes up. VARDIR is
on tmpfs, so the first start after each boot compiles. Without a
`capabilities` file, that compile also probes the kernel. To make boot
faster, write one with `shorewallng show -f capabilities >
/etc/shorewallng/capabilities` (and the same with `shorewallng6` for IPv6),
and regenerate it after kernel, nftables or iptables upgrades.

The Makefile refers only to its `files/` directory and `USE_SOURCE_DIR`,
which defaults to a path relative to the Makefile's real location (`../..`
from `pkg/openwrt`). To build with another SDK, link its
`package/shorewallng` to `pkg/openwrt` (for example `ln -s
../../shorewallng/pkg/openwrt package/shorewallng`). Override the source
with `make package/shorewallng/compile USE_SOURCE_DIR=/path`.
