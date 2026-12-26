# Moving from Shorewall to shorewallng

shorewallng reads Shorewall 5.2 configurations: the same files, columns,
macros and actions. A working Shorewall 5.2 configuration needs a few
changes before shorewallng accepts it: its files have new names and paths,
some `shorewall.conf` options are gone, a few values are read more strictly,
and some commands have changed. This guide goes through them in order and
ends with a checklist.

* [1. Before you start](#1-before-you-start)
* [2. Installing next to or instead of Shorewall](#2-installing-next-to-or-instead-of-shorewall)
* [3. Copying and renaming the configuration](#3-copying-and-renaming-the-configuration)
* [4. Paths to change](#4-paths-to-change)
* [5. Options that must be deleted](#5-options-that-must-be-deleted)
* [6. Unknown names are errors](#6-unknown-names-are-errors)
* [7. Changed options and values](#7-changed-options-and-values)
* [8. Where variables come from](#8-where-variables-come-from)
* [9. Shell code in the configuration](#9-shell-code-in-the-configuration)
* [10. Start-up output and the packet log](#10-start-up-output-and-the-packet-log)
* [11. Removed commands](#11-removed-commands)
* [12. Command-line changes](#12-command-line-changes)
* [13. Enabling the service](#13-enabling-the-service)
* [14. Checklist](#14-checklist)
* [15. The nftables back end](#15-the-nftables-back-end)

Every difference from Shorewall 5.2.9 is listed in
[DIFFERENCES.md](DIFFERENCES.md); this guide covers the ones that need
action when you move. The man pages (shorewallng(8), shorewallng.conf(5),
shorewallng-params(5) and the shorewallng-*(5) file pages) are the
reference.

## 1. Before you start

* **Convert old files with Shorewall 5.2 first.** shorewallng has no
  `update` command. A configuration that still has the legacy files
  `masq`, `tcrules`, `tos`, `blacklist`, `routestopped` or `notrack`, or
  options that Shorewall 5.2 had already eliminated, must be converted with
  Shorewall 5.2's `shorewall update` (and `shorewall6 update`) before you
  copy it. shorewallng refuses those files with an error that names them.
* **No embedded Perl.** `?BEGIN PERL`, `?PERL` and the Perl user exits
  `compile` and `initdone` are errors. Rewrite them in shell (`?BEGIN
  SHELL`) or as plain configuration.
* **No Shorewall-lite and no remote commands.** shorewallng compiles and
  runs on the machine it protects (section 11).
* **No Shorewall-init.** Nothing closes the firewall before the network
  comes up, and a failed start leaves the host unfiltered. Read "When a
  start fails" in the README before you enable the service.
* **nftables by default.** shorewallng writes the ruleset for nftables
  unless `shorewallng.conf` sets `BACKEND=iptables`. Section 15 says what
  a Shorewall configuration may need for nftables. To move in two steps,
  set `BACKEND=iptables` first (the rules Shorewall wrote, in the same
  iptables tables), and change to nftables later.

## 2. Installing next to or instead of Shorewall

shorewallng uses its own names and paths, so its packages can be installed
while Shorewall is still installed:

| What | Shorewall 5.2 | shorewallng |
|------|---------------|-------------|
| Command | `shorewall`, `shorewall6` | `shorewallng`, `shorewallng6` (one binary; `-4`/`-6` choose the family) |
| Configuration | `/etc/shorewall/`, `/etc/shorewall6/` | `/etc/shorewallng/`, `/etc/shorewallng6/` |
| Option file | `shorewall.conf`, `shorewall6.conf` | `shorewallng.conf`, `shorewallng6.conf` |
| Macros and actions | `/usr/share/shorewall/`, `/usr/share/shorewall6/` | `/usr/share/shorewallng/` (IPv6-only files in `/usr/share/shorewallng/ipv6/`) |
| State (VARDIR) | `/var/lib/shorewall/`, `/var/lib/shorewall6/` | `/var/lib/shorewallng/`, `/var/lib/shorewallng6/` (OpenWrt: `/tmp/state/shorewallng[6]`) |
| systemd units | `shorewall.service`, `shorewall6.service` | `shorewallng.service`, `shorewallng6.service` |
| SysV init scripts | `/etc/init.d/shorewall[6]` | `/etc/init.d/shorewallng[6]` |
| Service options | `/etc/default/shorewall[6]` | `/etc/default/shorewallng[6]` |
| Installation paths | `shorewallrc` | built in; `--rc FILE` overrides them |
| Man pages | shorewall(8), shorewall-rules(5), ... | shorewallng(8), shorewallng-rules(5), ... |

**Do not run both at the same time.** Both load complete rulesets, so
whichever starts last replaces or overrides the other's rules, and each
one's `stop` or `clear` can remove the other's. Before you start shorewallng, stop
and disable Shorewall (and Shorewall-init, if installed):

    systemctl disable --now shorewall shorewall6          # systemd
    update-rc.d shorewall disable; service shorewall stop  # SysV init

On OpenWrt, remove the feed's `shorewall` and `shorewall6` packages (their
hotplug scripts would otherwise start Shorewall again).

To replace Shorewall, keep its packages installed until shorewallng works,
then remove them. Keep a copy of `/etc/shorewall` and `/etc/shorewall6`.

## 3. Copying and renaming the configuration

shorewallng does not read `/etc/shorewall` or `/etc/shorewall6`. Copy each
directory and rename the option file:

    cp -a /etc/shorewall/. /etc/shorewallng/
    mv /etc/shorewallng/shorewall.conf /etc/shorewallng/shorewallng.conf

    cp -a /etc/shorewall6/. /etc/shorewallng6/
    mv /etc/shorewallng6/shorewall6.conf /etc/shorewallng6/shorewallng6.conf

Without the rename, shorewallng reports that `shorewallng.conf` does not
exist. The package installs templates into `/etc/shorewallng[6]`; the copy
replaces those of the same name. The others are the same as Shorewall
5.2's templates, which a Shorewall configuration directory also had unless
you deleted them (note `conntrack`, which attaches the conntrack helpers
when AUTOHELPERS=Yes). The templates are installed with mode 0755/0644:
everyone may read them, only root may write them. Others must not be able
to write the directories or their files (the commands that compile warn
when they can).

A `capabilities` file copied from Shorewall can be used. A capability that
it does not list is probed when the configuration first needs it (as
root). To be sure the file matches the running kernel, write a new one
with `shorewallng show -f capabilities > /etc/shorewallng/capabilities`
(and the same with `shorewallng6`), or delete it to probe at every
compile.

## 4. Paths to change

The copied files still name Shorewall's directories. Check these settings:

* **CONFIG_PATH** in `shorewallng.conf`. Shorewall's templates set
  `":${CONFDIR}/shorewall:${SHAREDIR}/shorewall"`, which still means
  `/etc/shorewall` and `/usr/share/shorewall`: with Shorewall installed,
  shorewallng would read Shorewall's macros and actions (which may differ
  from its own), and without it the files are missing. Use:

      CONFIG_PATH=":${CONFDIR}/shorewallng:${SHAREDIR}/shorewallng"

  and in `shorewallng6.conf`:

      CONFIG_PATH=":${CONFDIR}/shorewallng6:${SHAREDIR}/shorewallng/ipv6:${SHAREDIR}/shorewallng"

  The IPv6 path must list `${SHAREDIR}/shorewallng/ipv6` before
  `${SHAREDIR}/shorewallng`, or the IPv4 versions of macros such as Ping
  are used; the compiler warns when it does not. If you keep your own
  macros in a shared directory, list it as before.
* **SUBSYSLOCK.** Shorewall's templates set
  `/var/lock/subsys/shorewall[6]`. Leave it empty, as shorewallng's
  templates do, or name a file of shorewallng's (on OpenWrt the package
  sets `/var/lock/shorewallng[6]`).
* **LOCKFILE.** Empty means `$VARDIR/lock`. A path in Shorewall's state
  directory must change.
* **VARDIR.** shorewallng keeps its state in `/var/lib/shorewallng[6]`. A
  `vardir` file in the configuration directory (`VARDIR=...`) moves it; if
  you copied one, make it name a directory of shorewallng's. The state of
  Shorewall (its compiled script and the configurations saved with
  `shorewall save`) is not used: after the first start, run `shorewallng
  save` if you use `restore`. As root, shorewallng refuses a VARDIR that
  is not owned by root or that group or others can write
  (`chown root <dir> && chmod go-w <dir>`), and warns about a
  configuration directory, or a file in it, that others can write
  (`chmod o-w <path>`).
* **Other references** to `/etc/shorewall`, `/var/lib/shorewall`,
  `/usr/share/shorewall` or the `shorewall` command in your own files:
  `params`, INCLUDE lines, user exits (`init`, `start`, `started`, ...),
  `lib.private`, `isusable`, and scripts outside the configuration (DHCP
  hooks, cron jobs, monitoring).
* **shorewallrc.** shorewallng reads no shorewallrc file. Its paths are
  built in (see "Installed paths" in the README); `--rc FILE` (a file in
  shorewallrc syntax) overrides CONFDIR, SHAREDIR and VARDIR.

## 5. Options that must be deleted

These options are gone (SHOREWALL_SHELL is renamed; see below). Setting one in `shorewallng.conf` is an **error**
for every command that compiles (`check`, `compile`, `start`, `restart`,
`reload`, `try`, `safe-*`); the message names the option and says what
replaces it. The other commands (`stop`, `clear`, `status`, `show`, `dump`,
`logwatch`, ...) only warn, so you can still stop the firewall. Delete the
lines.

Removed by shorewallng:

| Option | What replaces it |
|--------|------------------|
| STARTUP_ENABLED | The init system decides whether the firewall starts at boot (section 13) |
| PAGER | The PAGER environment variable; `-p` turns the pager off |
| LOGFILE | The log commands find the packet log themselves; `--log-file=PATH` names another file (section 10) |
| STARTUP_LOG, LOG_VERBOSITY | The init system keeps the start-up output (section 10) |
| DISABLE_IPV6 | The sysctl `net.ipv6.conf.all.disable_ipv6=1` (for example in a file under `/etc/sysctl.d`), or shorewallng6 with a configuration whose policies drop (with Yes, Shorewall's IPv4 firewall set the ip6tables policies to DROP on every start) |
| PERL, PERL_HASH_SEED, SHOREWALL_COMPILER | Nothing: shorewallng does not use Perl and has one compiler |
| RSH_COMMAND, RCP_COMMAND, FIREWALL | Nothing: the remote commands are not supported |
| PKTTYPE, FAST_STOP | Nothing: Shorewall 5.2.9 ignored them too |
| DELAYBLACKLISTLOAD, RFC1918_STRICT | Nothing: Shorewall 5.2.9 ignored the setting Yes (with a warning), and No was the default |
| DYNAMIC_ZONES | The `dynamic_shared` zone option and the `add` and `delete` commands (Shorewall 5.2.9 ignored DYNAMIC_ZONES=Yes too) |
| USE_ACTIONS | Nothing: actions are always used (Shorewall 5.2.9 ignored USE_ACTIONS=No too) |

Already removed or renamed by Shorewall, and errors in shorewallng too:

| Option | What replaces it |
|--------|------------------|
| LOGRATE, LOGBURST | LOGLIMIT |
| WIDE_TC_MARKS, HIGH_ROUTE_MARKS | TC_BITS, MASK_BITS, PROVIDER_BITS and PROVIDER_OFFSET |
| BLACKLISTNEWONLY | BLACKLIST |
| LEGACY_RESTART | RESTART=restart or RESTART=reload |
| AUTO_COMMENT | AUTOCOMMENT |
| BLACKLIST_LOGLEVEL | BLACKLIST_LOG_LEVEL |
| INLINE_MATCHES | `;;` adds matches to a rule |
| IPSECFILE | IPsec zones are defined in the zones file |
| LOAD_HELPERS_ONLY | Only the modules in the helpers file are loaded |
| CHAIN_SCRIPTS | Nothing: embedded Perl is not supported |
| EXPORTPARAMS, LEGACY_FASTSTART, MODULE_SUFFIX, MAPOLDACTIONS | Nothing |

Renamed by shorewallng (the old name is an error, the new one means the
same):

| Option | New name |
|--------|----------|
| SHOREWALL_SHELL | SHOREWALLNG_SHELL |

Two options are accepted with one setting only; any other setting is an
error. BRIDGING may only be `No` or empty (Shorewall 4.4 removed
BRIDGING=Yes; use the `bport` zone type), and RFC1918_LOG_LEVEL may only be
empty (the `norfc1918` interface and host option is gone). LOG_BACKEND=ULOG
and the ULOG log level are errors too: use NFLOG. The `deprecated/`
directory of Shorewall's sample configurations is not provided.

`shorewallng check` lists each one with its line. Also check
`/etc/default/shorewallng[6]` and the service options (section 12).

## 6. Unknown names are errors

A name in `shorewallng.conf` that is not an option is an error for the
commands that compile, and a warning for the others. When an option is
spelled almost the same, the message suggests it:

    Unknown configuration option (BLACKLIST_DISPOSITON); did you mean BLACKLIST_DISPOSITION?

Shorewall 5.2.9 only warned and ignored the line, so a typo silently left
the default in force. Your own variables (for example `MYFEATURE=Yes` for
an `?IF $MYFEATURE` test) do not belong in `shorewallng.conf`: move them to
`params` or the environment (section 8).

## 7. Changed options and values

Check each of these in your configuration. The details, and the other
differences in what the configuration files accept, are in
[DIFFERENCES.md](DIFFERENCES.md) under "Intentional differences from
Shorewall 5.2.9".

* **A number with a leading 0 is octal**, as in Shorewall 5.2.9: `010` is
  8, and `08` is an error. This applies in `shorewallng.conf` (TC_BITS,
  MASK_BITS, PROVIDER_BITS, PROVIDER_OFFSET, ZONE_BITS, OPTIMIZE) and in
  the other files: marks and masks, ports (also DNAT and REDIRECT server
  ports), provider numbers, interface option values and traffic-shaping
  values (versions before 1.0.0 read them as decimal; see
  [CHANGELOG.md](../CHANGELOG.md)). Check every number written with a
  leading 0, and drop the 0 where you meant decimal.
* **AUTOMAKE** accepts `Yes`, `No`, an empty value, `Recursive` or
  `recursive`, and a depth from 1 to 99. `0`, `00`, `05` and `RECURSIVE`
  are errors: write `No`, `5` or `recursive` instead.
* **Value quoting.** A value in `shorewallng.conf` is bare (no white space,
  no quotes), wholly in double quotes (variables expanded; `\"` is a
  quote) or wholly in single quotes (taken as written). Partly quoted
  values such as `say"hi"`, an unclosed quote and white space in a bare
  value are errors at their line. Quote the whole value.
* **IGNOREUNKNOWNVARIABLES defaults to No.** Without the line, an undefined
  `$NAME` in a configuration file is an error at the line that uses it
  (Shorewall 5.2.9 replaced it with nothing, which can widen a rule).
  Inside `shorewallng.conf` itself an undefined variable is always an
  error. `?IF` tests are not affected. Define the variable, in `params` or
  the environment, or set IGNOREUNKNOWNVARIABLES=Yes.
* **AUTOHELPERS defaults to No.** A configuration that sets AUTOHELPERS,
  to Yes or No, works as before. If yours does not set it, or sets it empty,
  Shorewall 5.2.9 attached the conntrack helpers to all traffic on their
  standard ports; now only the macros (`FTP`, `SIP`, ...), the HELPER column
  and your own `conntrack` entries do. Connections that a policy accepts
  (`loc net ACCEPT`), or a rule without a macro or helper (`ACCEPT loc net
  tcp 21`), lose the helper that active FTP, PPTP or SIP through NAT needs.
  Add a macro rule such as `FTP(ACCEPT) loc net`, or set AUTOHELPERS=Yes to
  keep the old behaviour.
* **HELPERS** takes the documented helper names only: write `ftp`, not
  `ftp-0` (the same for `irc`, `sane`, `sip` and `tftp`).
* **RPFILTER_DISPOSITION** takes DROP or A_DROP. REJECT and A_REJECT are
  errors (Shorewall 5.2.9 accepted them and then failed on every `rpfilter`
  interface).
* **Log tags** on SFILTER_LOG_LEVEL and LOGALLNEW (`info:spoof`) now go
  into the log prefix; log parsers that match those prefixes may need a
  change.
* **Stricter addresses.** An IPv4 address with a leading zero in an octet
  (`192.168.01.0/24`) is an error; write the octet without the zero.
* **Interface names and raw iptables text.** Interface names in every file
  must be valid kernel names, and the text after `;;` or in
  `IPTABLES(...)` may not contain `$(`, back-quotes, unbalanced quotes or
  a trailing backslash. Such lines are errors at their line.
* **The DSCP column of the IPv4 mangle file is named `dscp`** in the
  column=value form (`MARK(1):P - - ; dscp=CS1`), as in the IPv6 file and
  as the column heading and shorewallng-mangle(5) say. Shorewall 5.2.9
  named it `scp` for IPv4 only, and refused `dscp=`. `scp=` is now an
  error at its line ("unknown column (scp); the column is named dscp:
  write dscp=CS1"): write `dscp=` instead, in the mangle file and in
  mangle actions.
* **One `=` per interface option.** An interface option whose value
  contains another `=` (`mss=1400=9999`, or `mss=1400=routeback` where a
  comma is missing) is an error at its line; Shorewall 5.2.9 ignored the
  second `=` and what followed it. Correct the option.
* **No run-time port variables in tcfilters.** `%{name}` in the DPORT or
  SPORT column of the tcfilters file is an error at its line (Shorewall
  5.2.9 wrote port 0, a filter that matched nothing). Write the port
  number or service name.
* **Five OUT-BANDWIDTH fields in tcinterfaces.** More than five fields
  (`rate:burst:latency:peak:minburst:...`) are an error at the line;
  Shorewall 5.2.9 ignored the extra ones. Remove them.
* **Event names start with a letter or `_`.** An IfEvent, SetEvent,
  ResetEvent or AutoBL event whose name starts with `[`, `]` or `^` is an
  error ("Invalid event name"); rename it.
* **netmap PROTO, DPORT and SPORT apply.** A netmap line with a protocol
  or ports (`DNAT 10.20.0.0/24 eth0 192.168.2.0/24 - tcp 80`) now maps only
  that traffic; Shorewall 5.2.9 ignored these columns and mapped every
  protocol and port of the networks. Check each netmap line that sets
  them: clear the columns (`-`) where the whole network must be mapped.

* **IP_FORWARDING=On, `stop` and `clear`.** With On (the default), `stop`
  and `clear` now turn packet forwarding off; Shorewall 5.2.9 turned it
  on. If your `stoppedrules` let local hosts reach other networks through
  the stopped firewall, or you rely on a cleared firewall routing, that
  traffic is no longer routed. To keep it, set IP_FORWARDING=Keep and
  enable forwarding yourself (sysctl).

* **The default LOGFORMAT is `"%s %s "`.** Shorewall 5.2's templates and
  samples set this value already. A configuration that does not set
  LOGFORMAT, or sets it empty, logs packets with the prefix `net-fw DROP `
  instead of `Shorewall:net-fw:DROP:`. If you or your log tools (logcheck, fail2ban,
  syslog filters, `grep Shorewall:`) search the log for "Shorewall:", set
  `LOGFORMAT="Shorewall:%s:%s:"` to keep the old prefix, or change the
  searches. With the new default, zone names may have up to 10 characters.
  `show log`, `logwatch` and `hits` find the packets by their fields
  whatever the prefix.
* **Names in the running firewall and the compiled script.** shorewallng
  names these after itself. Change your user exits (`init`, `start`,
  `started`, ...), `lib.private` and scripts outside the configuration
  (monitoring, cron jobs) that use the old names:

  | Shorewall | shorewallng |
  |-----------|-------------|
  | chain `shorewall` (filter table: the firewall is started), for example `iptables -L shorewall -n` | chain `shorewallng`; with BACKEND=nftables `nft list chain ip shorewallng .kshorewallng` |
  | nat chain `SHOREWALL` (DOCKER=Yes) | `SHOREWALLNG` |
  | `$SHOREWALL_VERSION` | `$SHOREWALLNG_VERSION` |
  | `shorewall_is_started`, `shorewall6_is_started` | `shorewallng_is_started`, `shorewallng6_is_started` |
  | `$g_shorewalldir` | `$g_shorewallngdir` |
  | `$SHOREWALL_SHELL` (used by `run_it`) | `$SHOREWALLNG_SHELL` |
  | hashlimit tables `shorewall0`, `shorewall1`, ... | `shorewallng0`, `shorewallng1`, ... |

  A variable in `params` whose name starts with `SHOREWALLNG_` is an
  error, as one that starts with `SHOREWALL_` is.
* **BACKEND.** A new option: `nftables` (the default) or `iptables`.
  Without it a Shorewall configuration compiles for nftables; section 15
  describes what that needs.

## 8. Where variables come from

A `$NAME` in a configuration file, in a value of `shorewallng.conf`, in
`?IF`/`?ELSIF` or in `params` is looked up in this order:

1. the built-in variables (CONFDIR, SHAREDIR, VARDIR, PRODUCT,
   CONFIG_PATH, FW, SW_DBL_IPSET, SW_DBL_TIMEOUT);
2. the variables set in `params` and by `?SET`;
3. the options of `shorewallng.conf` (and, in expressions, the
   capabilities);
4. the environment shorewallng was started with.

An environment variable with the name of a built-in variable, an option or
a capability is not visible to the configuration files:
`AUTOHELPERS=No shorewallng restart` does not change the option. `params`
itself sees the whole environment, as a shell does.

So a variable can switch rules at run time, for example a rule that exists
only while the Internet interface has an address:

    ?IF $WAN_HAS_IP
    ACCEPT          net             $FW             tcp     22
    ?ENDIF

* **From a hotplug script, a DHCP hook or by hand**, pass it on the command
  line: `WAN_HAS_IP=1 shorewallng restart`.
* **At boot**, set it in `/etc/default/shorewallng`
  (`/etc/default/shorewallng6`): the systemd unit and the SysV init script
  export every variable that file sets. OpenWrt's init script reads no
  such file; pass the variable on the command line there.
* **With AUTOMAKE**, the compiled script records the environment variables
  the compile looked up, and `start`, `restart` and `reload` compile again
  when one of them has another value.

See "Where variables come from" in shorewallng-params(5).

## 9. Shell code in the configuration

`check`, `compile` and the commands that compile run shell code from the
configuration: a `params` file that is more than simple assignments,
`?BEGIN SHELL` blocks and `SHELL` lines. That code runs with the
environment shorewallng was started with. Two consequences:

* **AUTOMAKE never reuses the compiled script** of such a configuration:
  it compiles on every `start`, `restart` and `reload`, because it cannot
  know which variables the shell code read. Write `params` as plain
  `NAME=value` lines where you can.
* **Boot and a manual run can differ.** The init system (systemd, SysV
  init, procd), a root login shell, `sudo` and a hotplug script each start
  shorewallng with a different environment (PATH, HOME, locale and
  whatever the caller set). Test a change with the environment the boot
  will use, for example

      env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin shorewallng check

  or with `systemd-run`, and set the variables that matter explicitly, in
  `/etc/default/shorewallng` or on the command line.

See "Shell code and the environment" in shorewallng-params(5).

## 10. Start-up output and the packet log

**Start-up output.** There is no start-up log file any more (STARTUP_LOG
and LOG_VERBOSITY are removed):

* Under systemd, the journal keeps the output: `journalctl -u shorewallng`
  (or `shorewallng6`).
* Under the SysV init script, and OpenWrt's init and hotplug scripts, the
  errors of `start`, `restart` and `reload` go to the system log at
  daemon.err, tagged `shorewallng` or `shorewallng6` (`logread` on
  OpenWrt).
* The "start failed" and "Cleared" messages that the firewall script sends
  to the system log are unchanged.

`/etc/logrotate.d/shorewallng` is no longer installed, and old
`/var/log/shorewallng*-init.log*` files can be deleted. A modified init
script no longer needs to set SHOREWALL_INIT_SCRIPT.

**The packet log.** LOGFILE is removed. `show log`, `dump`, `hits` and
`logwatch` find the log themselves, in this order:

1. the systemd journal (`journalctl -k`, the current boot only);
2. `logread`, when a BusyBox `syslogd -C` or OpenWrt `logd` buffer is
   running;
3. `/var/log/kern.log`, `/var/log/messages`, `/var/log/syslog` (the first
   that can be read);
4. `logread`.

Their heading names the source. If your LOGFILE pointed elsewhere (ulogd
with NFLOG, a separate syslog file), pass the file with `--log-file=PATH`,
for example `shorewallng show --log-file=/var/log/ulogd.syslogemu log`.

## 11. Removed commands

| Shorewall | shorewallng |
|-----------|-------------|
| `remote-start`, `remote-restart`, `remote-reload`, `remote-getrc`, `remote-getcaps` | Usage error (exit status 2): run shorewallng on the target system |
| `export`, `compile -e`, the global `-e` (Shorewall-lite) | Usage error: install shorewallng on the target system and compile there |
| `update`, `--update` | Usage error: convert with Shorewall 5.2 first (section 1) |
| The global `-l` (lite) | Not an option |
| The `trace` and `debug` keywords before a command | `-T` and `-D` |

## 12. Command-line changes

The command line is read by one parser with the usual rules, and some forms
that Shorewall accepted are usage errors now. Each message names the new
form. The full table is "Command-line changes" in
[DIFFERENCES.md](DIFFERENCES.md); the ones met most often:

| Shorewall | shorewallng |
|-----------|-------------|
| `-v0`, `-v1`, `-v2`, `-v-1` | `--verbosity=0`, ... (`-v` only adds 1) |
| `nolock` as the first argument | `--nolock` or `-N` |
| `co`, `ck` | `compile`, `check` |
| `logwatch -30` | `logwatch -- -30` |
| `-V` (verbose) | `-v`; `-V` prints the version |
| A lone `-` ending the options | `--` |

Also changed:

* **Exit statuses** follow the GNU convention: 0 success, 1 failure, 2
  usage error, 70 internal error. Shorewall used 2 for most errors and 1
  when no command was given. Scripts that test for a specific status may
  need a change. See "Exit statuses" in the README and in DIFFERENCES.md,
  and EXIT STATUS in shorewallng(8).
* **The pager** is used only when the PAGER environment variable is set
  and standard output is a terminal; `-p` turns it off. There is no PAGER
  option, and DEFAULT_PAGER in an `--rc` file is not read.
* **compile and check** take `-c DIR` for the configuration directory.
  They have no `-t`, `-l` or `--log-verbosity` options, and the global
  `-t`, `-T`, `-D`, `-N`, `-x`, `-n`, `-f` and `-p` are usage errors with
  them. They also check the shell syntax of the generated script.
* **`--log-file=PATH`** for `show log`, `dump`, `hits` and `logwatch`
  (section 10).
* **`call`** always calls a function of the generated script.

**Service options.** The systemd units and init scripts pass OPTIONS,
STARTOPTIONS, RESTARTOPTIONS and RELOADOPTIONS from
`/etc/default/shorewallng[6]` to the command as they are. If you carry over
values from `/etc/default/shorewall[6]`, or from a modified init script,
replace the forms above: a value such as `-v0` or `nolock` makes the
service fail with a usage error.

## 13. Enabling the service

The Debian packages install the service but do not enable or start it,
and an upgrade leaves it as it was (enabled or not, running or not). The
OpenWrt packages have no install scripts of their own, so OpenWrt's
standard post-install script applies: a fresh installation enables the
service and starts it, and an upgrade starts it. With the shipped
templates that start fails to compile and loads nothing, but the service
stays enabled and starts at the next boot or `lan` event with whatever
`/etc/shorewallng[6]` then holds. On OpenWrt, disable the service straight
after installing (`/etc/init.d/shorewallng disable`) until the copied
configuration passes `check`; see "OpenWrt packages" in the README.

Whether the firewall starts at boot is decided by the init system alone
(there is no STARTUP_ENABLED option). Once the configuration passes
`check` and has been started successfully:

    systemctl enable --now shorewallng            # systemd
    update-rc.d shorewallng enable                # SysV init
    /etc/init.d/shorewallng enable                # OpenWrt

and the same with `shorewallng6` for IPv6. `systemctl stop shorewallng`
runs `shorewallng stop`, which leaves the stopped state (`stoppedrules`),
not an open firewall.

## 14. Checklist

1. Convert the configuration with Shorewall 5.2's `shorewall update` if it
   still has legacy files or Perl (section 1).
2. Install shorewallng (and shorewallng6). On OpenWrt, then disable the
   service, which the installation enabled (section 13).
3. Copy `/etc/shorewall[6]` to `/etc/shorewallng[6]` and rename the option
   file to `shorewallng.conf` / `shorewallng6.conf` (section 3).
4. Fix CONFIG_PATH, SUBSYSLOCK, LOCKFILE, a `vardir` file and other paths
   that name Shorewall (section 4).
5. Delete the removed options (section 5), and move your own variables
   from `shorewallng.conf` to `params` or the environment (section 6).
6. Check numbers with a leading 0, AUTOMAKE, quoted values,
   IGNOREUNKNOWNVARIABLES, AUTOHELPERS, HELPERS and RPFILTER_DISPOSITION
   (section 7).
7. Set the variables the configuration needs at boot in
   `/etc/default/shorewallng[6]` (section 8).
8. Replace old command-line forms in `/etc/default/shorewallng[6]`, init
   scripts and your own scripts, and check scripts that test exit statuses
   (section 12).
9. Consider allowing management access in `stoppedrules` (see "When a
   start fails" in the README).
10. Stop and disable Shorewall and Shorewall-init (section 2). For the
    nftables back end (the default), also go through section 15, or set
    `BACKEND=iptables`.
11. Run `shorewallng check` (and `shorewallng6 check`) until it reports no
    error, also with the boot environment if the configuration uses the
    environment or shell code (section 9).
12. Start the firewall with a way back: `shorewallng safe-start`, which
    stops it again unless you confirm within 60 seconds, or `shorewallng
    try /etc/shorewallng 60`, which goes back to the old state after 60
    seconds.
13. Enable the service (section 13).

After every later upgrade of shorewallng, run `shorewallng check` again
before the next reboot (see "Upgrading" in the README).

## 15. The nftables back end

shorewallng writes the ruleset for nftables, which the script loads with
`nft` into shorewallng's own table (`table ip shorewallng`, `table ip6
shorewallng`), unless `shorewallng.conf` (`shorewallng6.conf`) sets
`BACKEND=iptables`. This is the default (`BACKEND=nftables`, empty, or not
set); versions before 1.0.0 used iptables by default. A
configuration that works with iptables (Shorewall's, or shorewallng's
with `BACKEND=iptables`) usually needs no change; the exceptions are
below, and every difference is in
[DIFFERENCES.md](DIFFERENCES.md#the-nftables-back-end). The steps are
written for a firewall that runs with iptables now; for a new
installation, steps 1 to 5 apply. Change one address family at a time.

To stay with iptables, set `BACKEND=iptables` (a configuration from a
shorewallng version before 1.0.0 without a BACKEND setting must get it, or it
compiles for nftables and `restart` refuses to run while the iptables
rules are loaded), and install the iptables packages: Debian's
`iptables` (recommended by the package, plus `ipset` and `arptables` for
the features that use them); on OpenWrt `iptables-nft`, `kmod-ipt-conntrack`,
`kmod-ipt-nat`, `kmod-ipt-raw`, `kmod-ipt-hashlimit` and
`iptables-mod-hashlimit` (`ip6tables-nft`, `kmod-ipt-raw6`, `kmod-ipt-nat6`
for IPv6).

1. **Check first.** Run `shorewallng check <directory>` on a copy of the
   configuration with `BACKEND=nftables` (or without a BACKEND setting;
   `check -r` shows the nft commands). A feature that nftables cannot express (the SWITCH column,
   bport zones, ACCOUNT, TARPIT, `TTL(+1)`, `CT --timeout`, the IPsec
   options `mode=`, `proto=` and `strict`, the hit count of the recent
   match and the shipped AutoBL, IfEvent and Limit actions that use it,
   ...) is an error that names the line. Remove or replace those lines. A `"` in a `?COMMENT` or log tag,
   and a `$` in a log tag or LOGFORMAT, are errors as well.
2. **Sets.** ipsets are not used. Declare every set that the configuration
   names (`+name` in a column, ADD and DEL rules, SAVE_IPSETS) in the new
   `sets` file (shorewallng-sets(5)), with its type and options. The
   dynamic blacklist set and the sets of dynamic zones are declared by the
   compiler. A set in the `tcfilters` file is an error: mark the packets in
   `mangle` and filter on the mark instead. Sets that other programs fill
   with `ipset` must be filled with `nft add element` instead.
3. **Raw iptables text.** The text after `;;` and in `IPTABLES(...)` is
   translated; text that has no nftables form (`-m u32`, `-m string`, ...)
   is an error. Write the nftables form after `;;nft` or in
   `NFT(...)`, and if the configuration must work with both back ends,
   select the text with `?if $BACKEND eq 'nftables'`.
4. **Settings that are ignored.** IPTABLES, IP6TABLES, ARPTABLES and
   IPSET are not used, and each one that is set gives a warning: empty
   them. A capabilities file written by an older version has no nftables
   part and is an error: write it again with `shorewallng show -f
   capabilities > /etc/shorewallng/capabilities`.
5. **Other nftables rules.** Every load, `stop` and `clear` replaces all
   `ip` and `arp` tables (IPv4) or `ip6` tables (IPv6), whichever program
   made them (with DOCKER=Yes, not Docker's). Disable services that load
   their own rules into those families. Tables of the `inet`, `bridge` and
   `netdev` families are never touched, so their rules still apply:
   disable the programs that make them too.
   * Debian and Ubuntu: `systemctl disable --now nftables` (its
     `/etc/nftables.conf` starts with `flush ruleset`, which would delete
     shorewallng's table at boot).
   * OpenWrt: `/etc/init.d/firewall disable` and `/etc/init.d/firewall
     stop` (firewall4's `table inet fw4` would filter the traffic as
     well).
6. **Switch.** Run `shorewallng clear` (`shorewallng6 clear`) with the old
   setting (`BACKEND=iptables`), then set `BACKEND=nftables` (or remove
   the setting) and start with a way back:
   `shorewallng safe-start` or `shorewallng try /etc/shorewallng 60`.
   `start` refuses to run while the iptables rules of shorewallng (or any
   rule in the legacy iptables tables) are loaded. Snapshots saved with
   `save` belong to the back end that saved them: run `save` again after
   the change.
7. **Tools.** `nft list table ip shorewallng` (or `shorewallng show`)
   lists the ruleset; the chain names are those of iptables, with the
   table in front for raw, nat and mangle (`nat/PREROUTING`), and a few
   characters and keywords written differently (`.kreject`). `nft monitor
   trace` shows what `shorewallng iptrace` traces. The recent lists of the
   shipped actions and of RATE rules are sets of the table
   (`recent.<name>`).
8. **UPnP.** miniupnpd's rules go into chains of shorewallng's table,
   which a `reload` keeps. miniupnpd (2.3.6 or later, its nftables build)
   must be told to use them, in its configuration file:

   ```
   upnp_nftables_family_split=yes
   upnp_table_name=shorewallng
   upnp_nat_table_name=shorewallng
   upnp_nat_chain=nat/UPnP
   upnp_nat_postrouting_chain=nat/MINIUPNPD-POSTROUTING
   upnp_forward_chain=forwardUPnP
   ```

   `upnp_nat_postrouting_chain` needs MINIUPNPD=Yes, and
   `upnp_forward_chain` the forwardUPnP action in the `rules` file. On
   OpenWrt the miniupnpd init script writes firewall4's table and chains
   into the configuration it generates; give it a configuration file of
   your own (the `config_file` option in `/etc/config/upnpd`) with these
   lines instead.

To go back, run `clear` with `BACKEND=nftables`, set `BACKEND=iptables`
and start again.
