# Differences from Shorewall 5.2.9

shorewallng compiles Shorewall 5.2 configurations and runs the Shorewall 5.2
shell runtime. This file lists where it behaves differently from Shorewall
5.2.9. [CHANGELOG.md](../CHANGELOG.md) lists the changes between
shorewallng versions.

* [Preprocessor expressions](#preprocessor-expressions)
* [Other changes](#other-changes)
* [The nftables back end](#the-nftables-back-end)
* [Intentional differences from Shorewall 5.2.9](#intentional-differences-from-shorewall-529)
* [Exit statuses](#exit-statuses)
* [Command-line changes](#command-line-changes)

The features of Shorewall 5.2 that shorewallng does not have, and the
`shorewallng.conf` options it has removed, are listed in the README under
"Dropped features". [MIGRATION.md](MIGRATION.md) describes how to move a
Shorewall configuration to shorewallng.

## Preprocessor expressions

`?IF`, `?ELSIF` and `?SET` expressions are evaluated by a small built-in
parser (no Perl). It supports literals, `$var`, `__CAPABILITY`, `__IPV4`,
`__IPV6`, `@n`, `!`, `&&`, `||`, `and`, `or`, `not`, numeric and string
comparisons, `=~` and `!~` (regex-lite syntax) and parentheses, with Perl-style
truthiness. Anything else is an error that names the expression.

## Other changes

* The nine shipped actions that used embedded Perl (Broadcast, Multicast,
  DropSmurfs, Limit, AutoBL, forwardUPnP, IfEvent, SetEvent, ResetEvent) are
  built in; their action files use `?BUILTIN <name>`.
* Error and warning messages are new. One about a configuration line names
  the file and line, then how the compiler got there, innermost first:
  `macro.SSH:9 (macro SSH used at /etc/shorewallng/rules:48)`,
  `rules.inc:2 (included from /etc/shorewallng/rules:7)`, `action.Limit:29
  (action Limit used at ...)`. Messages about the configuration as a whole
  (for example the sum of the provider loads) have no location. "... is not
  supported yet" means valid input that shorewallng does not implement;
  input refused on purpose says why (for example `?BUILTIN` outside an
  action file: "only allowed in action files"). Each warning is shown as
  soon as the line that causes it is read, among the progress messages of
  its file (for example the NULL_ROUTE_RFC1918 warning at the routes
  entry).
* `shorewallng.conf` has two options that Shorewall 5.2.9 does not have:
  `BACKEND` (`nftables`, the default, or `iptables`) and `NFT` (the path of
  `nft`). The nftables back end is described in its own section, [The
  nftables back end](#the-nftables-back-end).
* Names that a running firewall, its log or a user exit can see are
  shorewallng's own (see MIGRATION.md, section 7, for what to change):
  * The empty chain that says the firewall is started is `shorewallng` in
    the iptables filter table (Shorewall: `shorewall`), and `.kshorewallng`
    in shorewallng's nftables table. A firewall that Shorewall started is
    not seen as started (`status`, `start`, the back-end switch check).
  * With DOCKER=Yes, the nat chain that takes the POSTROUTING rules is
    `SHOREWALLNG` (Shorewall: `SHOREWALL`); the optimizer keeps it as it
    is, as it keeps Docker's chains.
  * The default LOGFORMAT is `"%s %s "` (the chain and the disposition, each
    followed by a blank; Shorewall: `Shorewall:%s:%s:`). It applies when
    LOGFORMAT is not set or empty; the templates and samples set it
    already. With it, zone names may have up to 10 characters (Shorewall's
    default allowed 5).
  * The option that names the shell of the compiled script is
    SHOREWALLNG_SHELL. SHOREWALL_SHELL is a removed option: an error when
    compiling, with a hint, and a warning for the other commands.
  * In the compiled script: `SHOREWALLNG_VERSION` (Shorewall:
    `SHOREWALL_VERSION`), `shorewallng_is_started` and
    `shorewallng6_is_started` (`shorewall_is_started`,
    `shorewall6_is_started`), and `g_shorewallngdir` (`g_shorewalldir`,
    the directory given to the command), and `run_it` runs scripts with
    `$SHOREWALLNG_SHELL`. User exits that use the old names must change.
    The params file may not set a variable whose name starts with
    `SHOREWALLNG_` (nor, as before, `SHOREWALL_`).
  * The hashlimit tables that the compiler names for per-address rate
    limits without a table name are `shorewallng0`, `shorewallng1`, ...
    (`/proc/net/ipt_hashlimit/`, `ip6t_hashlimit/`; the nftables back end's
    sets `hashlimit.shorewallng0`, ...; Shorewall: `shorewall0`, ...).
* The shipped data lives in one merged tree (`share/`): per-family differences
  use `?if __IPV4` / `?if __IPV6`, and IPv6-only macros are in `share/ipv6/Macros`.
* The SIP macro also allows SIP over TCP, 5060/tcp, and SIP over TLS,
  5061/tcp, without an explicit helper (the sip helper can only be
  attached to udp, and it cannot inspect encrypted signalling). Its
  5060/udp rule, with the sip helper when helpers are attached explicitly,
  is unchanged.
* The templates and samples do not set STARTUP_ENABLED, PAGER, PERL,
  PERL_HASH_SEED, RSH_COMMAND, RCP_COMMAND, FIREWALL, LOGFILE, STARTUP_LOG,
  LOG_VERBOSITY or DISABLE_IPV6, which shorewallng has removed (see "Dropped features"
  in the README). The templates set SUBSYSLOCK empty (Shorewall's set
  `/var/lock/subsys/shorewall[6]`, the original product's lock file), and
  the headers of `shorewallng.conf` and `shorewallng6.conf` name
  shorewallng's files and man pages. Comments in the templates explain
  `IP_FORWARDING=Keep`, the two- and three-interface samples'
  `stoppedrules` say that their rules pass no forwarded traffic while the
  firewall is stopped unless forwarding is kept on (`IP_FORWARDING=Keep`
  and the sysctl set by other means), and the one-interface and Universal samples say
  what a stopped firewall allows with their `ADMINISABSENTMINDED=Yes` and
  no `stoppedrules` entries.
* The Universal samples allow SSH only from an example address,
  `net:1.2.3.4` (IPv6: `net:[2001:db8::1234]`); Shorewall's allow SSH from
  anywhere. Replace the address with the one you manage the host from before
  you start the firewall, or a remote host loses SSH access.
* The Universal samples put one example interface, `enp4s0`
  (`net NET_IF dhcp,physical=enp4s0,routeback`), in the net zone;
  Shorewall's put every interface there (`net all dhcp,physical=+,routeback`).
  Set `physical=` to the name of your interface before you start the
  firewall. The IPv4 sample keeps `IP_FORWARDING=On`, the IPv6 sample
  `IP_FORWARDING=Keep`.
* The runtime library's default MODULESDIR also searches `/lib/modules/$(uname -r)`
  itself (as OpenWrt's Shorewall package patches it), on every platform.
  Apart from this, generated scripts differ from
  Shorewall 5.2.9's only in the quoting of values and state files described
  under "Intentional differences from Shorewall 5.2.9" below, and in the
  fixes listed there.
* The gateway that a script detects at run time (`detect` in the GATEWAY
  column of the providers file, and the run-time gateway variables of
  interfaces) must have the form of an address of the family; a source
  that gives anything else (the `findgw` user exit, a PPP peer, dhcpcd's
  info file, a dhclient lease, nmcli, a default or multipath route) is
  skipped for the next one. The value goes into the commands of the
  routing undo files, which the script runs later. dhcpcd's
  `dhcpcd-<interface>.info` is read with `sed` instead of being run with
  `eval`, and the first of its GATEWAYS is used (5.2.9 dropped only the
  last one).
* As root, VARDIR must be a directory owned by root that group and others
  cannot write: the commands that use it (the lifecycle commands, `dump`,
  `version -a`, `compile` to `$VARDIR/firewall`) fail with an error naming
  it and the fix otherwise, before they run anything from it. A missing
  VARDIR (and the directory of LOCKFILE) is created with mode 0700
  (Shorewall 5.2.9 used the umask and any existing directory). The
  commands that compile warn when the configuration directory, or a file
  in it, is writable by others (not for group write, read access or
  another owner), since root runs its params file and user exits. The saved rulesets and set
  listings of `save` are created with mode 0600 (5.2.9 changed the mode
  after writing them).
* A lock file (LOCKFILE) that is a symbolic link is refused, by the CLI
  and by the generated script ("Can't lock <file>: it is a symbolic
  link", exit status 1 from the CLI, 2 from the script), and the CLI never
  opens the lock file through one. With busybox `lock`, the CLI writes its
  PID only into a regular file of root's with no other name. Without
  busybox `lock` or procmail's `lockfile`, the script creates the lock
  file exclusively (the shell's noclobber) instead of waiting for it to
  disappear and then writing it. The script does not create SUBSYSLOCK
  when it is a symbolic link; it warns instead. Both files belong in a
  directory that only root can write (shorewallng.conf(5)).
* The shell runtime (lib.runtime, lib.common, prog.footer) is built into the
  binary and is not installed: there is no `/usr/share/shorewallng/runtime`.
  The generated script names these files without a path (`Functions imported
  from lib.common`). Editing an installed copy never had any effect; to change
  them, change share/runtime and rebuild.
* CLI messages are new, and so are the exit statuses: see "Exit statuses"
  below.
* The compiler has no `-t`/`--timestamp`, `-l`/`--log=FILE` or
  `--log-verbosity=N` options; they are usage errors (exit status 2), and so is
  the global `-t` with `compile` or `check`. The global `-t` still timestamps
  the messages of the other commands and of the generated script.
* The Perl compiler's options are gone: `check` and `compile` have no `-d`
  (debugger), `-p` (profiler), `-T` (stack traces), `-i` or `-D` options,
  and `-e`/`--export` is a usage error. `start`, `restart` and `reload`
  accept `-d`, `-T` and `-D` (`reload` and `restart` also `-i`) and ignore
  them.
* There is no start-up log (STARTUP_LOG and LOG_VERBOSITY are removed, and
  so is the logrotate file). `start`, `restart` and `reload` write to
  standard output and standard error only, which the init system keeps:
  under systemd, `journalctl -u shorewallng`. When standard error is
  neither a terminal nor the journal (systemd's JOURNAL_STREAM names it),
  as under the SysV init script or OpenWrt's init and hotplug scripts, the
  errors of these three commands also go to the system log through
  `logger -p daemon.err -t shorewallng` (`shorewallng6` for IPv6): the
  compiler's errors, a usage error, and the generated script's start-up
  errors (`startup_error`, `fatal_error`; the CLI tells the script with the
  variable SW_SYSLOG_ERRORS). `try` and `safe-*` are interactive or run
  under the caller's eye and do not log. The script's "start failed" and
  "Cleared" messages to the system log are unchanged. The init script no
  longer sets SHOREWALL_INIT_SCRIPT.
* DISABLE_IPV6 is removed, with both back ends: a setting of it is an error
  when compiling, like the other removed options. Shorewall 5.2.9's
  DISABLE_IPV6=Yes made every `start`, `restart` and `reload` of the IPv4
  firewall set the ip6tables policies to DROP (accepting only the loopback
  interfaces), and `clear` set them back to ACCEPT; the IPv4 script no
  longer touches IPv6 at all (the runtime's `disable_ipv6` is gone). To
  disable IPv6, set the sysctl
  `net.ipv6.conf.all.disable_ipv6=1`, or start shorewallng6 with a
  configuration whose policies drop.
* DELAYBLACKLISTLOAD, DYNAMIC_ZONES, RFC1918_STRICT and USE_ACTIONS are
  removed: a setting of one of them, even the default, is an error when
  compiling, like the other removed options. Shorewall 5.2.9 accepted them
  and ignored any setting other than the default (DELAYBLACKLISTLOAD=No,
  DYNAMIC_ZONES=No, RFC1918_STRICT=No, USE_ACTIONS=Yes) with a warning.
  Delete the lines (docs/MIGRATION.md, section 5).
* `call <function>` always calls a function of the generated script (Shorewall
  first looked for a function of its own CLI libraries).
* `-N` works as documented (Shorewall 5.2.9's option loop never consumes the
  `N`, so `shorewall -N <command>` loops forever). Shorewall's legacy first
  argument `nolock` is now `--nolock` (see "Command-line changes").
* safe-* read the answer themselves, with the timeout in seconds or with an
  `s`, `m` or `h` suffix (with dash as /bin/sh, Shorewall hands the read to
  bash, which rejects a suffixed timeout at once and accepts only a lower-case
  `y`).
* `start -f` and `restart -f` follow Shorewall 5.2's standard CLI: `-f`
  means "reuse `$VARDIR/firewall` if it is up to date" (start) or "run
  `$VARDIR/firewall` without compiling" (restart/reload). The fast restore
  from RESTOREFILE belonged to Shorewall-lite and is not provided. `ipcalc` and `ipdecimal`
  read octets and VLSMs as decimal (the shell's arithmetic reads `08` as bad
  octal), and `ipdecimal` rejects arguments that are not numbers; see also
  "`ipcalc`, `iprange` and `ipdecimal` refuse malformed input" below.

## The nftables back end

shorewallng writes the ruleset for nftables unless `BACKEND=iptables` is
set in `shorewallng.conf`. Shorewall 5.2.9 has only iptables. Where this
section does not say otherwise, a configuration means the same with both
back ends. shorewallng.conf(5) (BACKEND) describes the back end in full.

**Selecting it**

* `BACKEND` and `NFT` (the path of `nft`; empty: `nft` in PATH) are new
  options. Only the lower-case words are accepted; any other value is an
  error for every command. There is no command-line option for the back
  end.
* **nftables is the default.** A configuration that sets no BACKEND,
  or sets it empty, compiles for nftables; a Shorewall configuration too.
  If the running firewall was started with iptables, `restart`, `reload`
  and `start` refuse to run until `clear` (see "Loading, stopping and
  switching" below): set `BACKEND=iptables` to keep iptables, or change to
  nftables as MIGRATION.md (section 15) describes. The packages depend on
  nftables, and iptables is optional
  (Debian: `Depends: nftables`, `Recommends: iptables`, ipset no longer
  recommended; OpenWrt: the core nftables packages, no iptables
  packages). The systemd units start after nftables.service.
* With nftables, IPTABLES, IP6TABLES, ARPTABLES and IPSET are
  not used: every command that reads the file warns about each one that
  is set, and the iptables capability probe finds the programs in PATH. No
  command needs an iptables, arptables or ipset program.

**Loading, stopping and switching**

* The script loads the rules with `nft` into shorewallng's own table
  (`table ip shorewallng` / `table ip6 shorewallng`), in one transaction
  that deletes every other table of the address family (`ip` and `arp`
  for IPv4, `ip6` for IPv6; with DOCKER=Yes not the tables of iptables-nft
  and `docker*`; never `inet`, `bridge` or `netdev` tables or the other
  family's). A ruleset that nft refuses changes nothing. `stop` loads the
  stopped ruleset there in the same way, and `clear` deletes those tables.
  Other programs that keep rules in `ip`, `arp` or `ip6` tables (a service
  that loads `/etc/nftables.conf`) must be disabled; `inet` tables (such as
  OpenWrt's firewall4) are left as they are, and their rules apply too.
* The rules of the dynamic blacklist chain are kept over every load and
  over `stop`/`start` (with iptables, a `restart` with RESTART=restart put
  back those of the last `stop` or `reload`). The elements of the dynamic
  blacklist set, of the dynamic zones' sets and of the sets that
  SAVE_IPSETS names are carried over every load and `stop`, and the rules
  that miniupnpd added to the UPnP chains over `reload`.
* The compiled script records its back end: AUTOMAKE and `-f` compile
  again rather than run a script of the other back end, and `start`,
  `restart`, `reload`, `restore`, `try` and `safe-*` refuse to run while
  the other back end's rules are loaded, saying to run `clear` with the
  old setting first.
* When nft refuses a ruleset, the script names the configuration file and
  line of each rule that nft refused (from a `#@ <file>:<line>` comment
  that the nft input has before the rules of each configuration line);
  `-D` has no effect.

**Commands**

* The reports print nft's own listings: `show` and `dump` list
  shorewallng's table as `nft list table` lists it, `show <table>` and
  `show chain` only the chains asked for, by their names in the table
  (`nat/PREROUTING`, `.kreject`; see "Names" below); `-l` shows rule
  handles, `-b` keeps the rules whose counter has counted packets, `-x`
  changes nothing; `show nfacct` lists the table's named counters and
  `show saves` the configurations saved with nftables. `show event` and
  `show events` show nothing: the recent lists are sets of the table
  (`recent.<name>`), which `nft list set` lists. `reset` resets the
  counters with `nft reset` and names a chain by its name in the table in
  its messages; a chain that does not exist is a warning, as with
  iptables. Every chain named is reset, also after one whose reset fails
  (which is reported, exit status 1); Shorewall stopped at the first
  failure.
* `save` saves shorewallng's table as `nft list table` lists it (with the
  sets' elements; the counters only with `-C`) to `<file>-nft`, and for
  IPv4 shorewallng's arp table after it, whatever SAVE_ARPTABLES says;
  `restore` (and `safe-*` and `try` when they go back) loads it in one
  transaction that deletes the family's tables as a load does. The sets'
  elements are those that were saved (with iptables, the ipsets that
  SAVE_IPSETS does not save keep their current contents). `restore`
  refuses a configuration saved with the other back end, and after a
  failure the script restores RESTOREFILE only when it was saved with
  nftables. `stop` and `savesets` save the elements of the carried sets
  to `ipsets.save` as nft commands, and with SAVE_IPSETS a `start` loads
  them from there, as across a reboot.
* The dynamic commands change shorewallng's table with nft: `drop`,
  `reject`, `logdrop`, `logreject` and `allow` change the rules of the
  dynamic blacklist chain (`.kdynamic`) and `blacklist` the elements of
  the dynamic blacklist set; `open` and `close` add and delete rules that
  accept in that chain; `add` and `delete` change the elements of the
  dynamic zones' sets; `iptrace` adds a rule that sets `meta nftrace` to
  the raw table's PREROUTING and OUTPUT chains (seen with `nft monitor
  trace`). The arguments of `iptrace` and `open` are written by the back
  end's writer, so a match that needs a set, a helper or a named counter
  of its own is an error. A rule is found by nft's own form of it, so
  `noiptrace` and `close` find a rule whatever spelling added it
  (`1.2.3.4/32`, `-p 6`). `close <number>` takes the rule's handle, which
  `show opens` lists. The opens are not saved by `save`, `reload` or
  `stop`, as with iptables. `blacklist` takes only the option `timeout
  <seconds>`; the other ipset options are errors. `show opens` lists the
  rules that accept in the dynamic blacklist chain, with their handles,
  and `show dynamic <zone>` the elements of the zone's sets.
* The capabilities (probe and file) cover both back ends whatever BACKEND
  says (`show capabilities` below). With
  `BACKEND=nftables`, the features that nftables always has (port lists,
  per-address rate limits, the raw table, logging, marks, ...) need no
  iptables capability, and those that need a kernel module need its
  nftables capability (NFT_CONNLIMIT, NFT_NFLOG, NFT_QUEUE, NFT_XFRM,
  NFT_FIB, NFT_TPROXY, NFT_SECMARK). The preprocessor's tests of those
  iptables capabilities (`?IF __ADDRTYPE`, `$CT_TARGET`, `?REQUIRE`)
  answer the same feature with `BACKEND=nftables`, so the shipped
  Broadcast and Multicast actions use address types (`fib`) and the
  helper macros add their CT helper rules also on a host without
  iptables; `show capabilities` still shows the probed values.

**Sets**

* Sets are not ipsets: they are declared in a new file, `sets`
  (shorewallng-sets(5)), which the iptables back end does not read; a
  `+name` reference or ADD/DEL rule whose set the file does not declare is
  an error. The dynamic blacklist set and the sets of dynamic zones are
  sets of shorewallng's table, declared by the compiler; the sets that
  SAVE_IPSETS names must be declared in the sets file.
* The dynamic blacklist set takes networks and ranges, unless a rule of
  the configuration adds to it (a DYNAMIC_BLACKLIST timeout without
  `noupdate`, `src-dst`, the BLACKLIST policy, ADD and DEL), because
  nftables cannot add to a set of networks from a rule: `blacklist` of a
  network or range is then an error. A network that overlaps one already
  in a set of networks (the dynamic blacklist set, the dynamic zones'
  sets) is refused by nft.
* A set in the `tcfilters` file is an error (tc cannot see nftables sets:
  mark the packets in `mangle` and filter on the mark).

**How the configuration is written**

* With OPTIMIZE category 16 (part of `All`), adjacent rules of a chain
  that are the same but for one value of one match (an interface name, an
  address or network, an ICMP type, a TCP flag value, an address type, a
  port or port range) are one rule that tests the values as an anonymous
  set: the three rules of the Broadcast and Multicast actions are `fib
  daddr type { broadcast, anycast, multicast }`, the ICMPv6 types of
  AllowICMPs one `icmpv6 type { ... }` rule, the ports of OPTIMIZE's port
  combining one set without iptables' limit of 15. Only values that
  cannot match the same packet are merged, and never inverted matches,
  run-time values, matches with state of their own (rate limits, recent
  lists, ...), rules without a target, the dynamic blacklist chain or
  accounting chains (unless OPTIMIZE_ACCOUNTING=Yes). The merged rule has
  one counter, so `show`, `show -b` and `dump` list one count where
  iptables lists one for each rule; its comment and `#@` origin line join
  those of the rules it replaces as OPTIMIZE 16 joins comments. Without
  category 16 (`OPTIMIZE=15`, `0`, ...) every rule stays a rule of its
  own.
* Every rule has a counter. Comments and log prefixes are nft strings: a
  `"` in a comment (`?COMMENT`) or log prefix (log tag, LOGFORMAT), and a
  `$` in a log prefix, are errors (nft strings cannot hold them); a log
  prefix longer than nft takes (NFT_LOG_PREFIX_MAX: 126 bytes with nft
  1.0.9, 127 with later versions) is cut at the last whole character.
* Names: the chains of the four iptables tables share the one table; a
  chain of the raw, nat or mangle table gets its table's name and `/` in
  front (`nat/PREROUTING`); a character that nftables does not take in a
  name is written as `.` and a letter (`~` is `.t`), and a name that could
  be an nft keyword starts with `.k` (`reject` is `.kreject`).
* Conntrack helpers and connection events (CT entries of the conntrack
  file) are set in a second copy of the raw chains that runs just after
  connection tracking (`ct/...`; nftables can give a helper only to a
  tracked connection); each helper is an object of the table.
* Copying some bits of a mark between a packet and its connection
  (SAVE/RESTORE with a mask, provider marks) is one statement only where
  the kernel and nft have NFT_REG_BITWISE; elsewhere a chain of the table
  has one rule for each value that the rules of the configuration can give
  those bits, so a value that another program gives a mark is not copied,
  and a configuration whose rules give those bits a value known only when
  the packet passes (IPMARK's bits from the address, a shell variable as
  the mark, nftables text that sets a mark other than with constants), or
  more than 256 values, is an error on such a kernel, naming the rule.
* A recent-match list (sticky providers, RATE/event rules) is a set whose
  addresses expire after the time of the rules that test it; a list tested
  with different times (MACLIST_TTL) is a set for each time, and removing
  an address from such a list is not supported. The list is not limited
  to the recent module's 100 addresses (it holds up to 65535).
* NFACCT objects are named counters of shorewallng's table
  (`nfacct.<object>`), which `nft list counters` shows and the nfacct
  program does not; they start from zero at every start, restart and
  reload, where nfacct objects keep counting.
* The entries of the arprules file are rules of a second table, `table arp
  shorewallng`, which the IPv4 script loads in the same transaction as
  `table ip shorewallng` (its INPUT and OUTPUT chains are base chains at
  the arp family's input and output hooks).
* The time match (the TIME column) is tested in UTC, as iptables does by
  default: the script loads the rules with the time zone UTC (nft reads
  the times of day in its own time zone), and a time of day that passes
  midnight is tested as the hours outside the range between.
* TOS sets the DSCP and ECN fields that its mask covers whole (0xff, 0xfc,
  0x03). SECMARK and CONNSECMARK need a kernel and nft with secmark
  objects (NFT_SECMARK); each security context is an object of the table.
  Raw-text `TEE` is `dup to`, and `TCPOPTSTRIP` is `reset tcp option`.
  `-m multiport --ports` (either port, as the stoppedrules file writes it)
  is a set of port pairs.
* With DOCKER=Yes, Docker's rules stay in Docker's own tables and are
  neither saved nor put back; shorewallng's FORWARD chain accepts the
  traffic of DOCKER_BRIDGE. The UPnP chains are in shorewallng's table, and
  miniupnpd must be configured to use them (version 2.3.6 or later,
  `upnp_nftables_family_split=yes`).

**Raw text**

* Raw iptables text (after `;;`, and in `IPTABLES(...)` and
  `IP6TABLES(...)`) is read as iptables reads it (an option shortened to
  an unambiguous prefix or given by another of its names, lower-case TCP
  flag names, `-m udp`, `-m icmp`, `-m pkttype`, `--set-xmark`,
  CONNMARK's `--nfmask`/`--ctmask`, a log prefix before the level, ...)
  and written as the nftables rule that does the same. Text that has no
  nftables form (`-m u32`, `-m string`, `-m ecn`, `-f`, ...) is an error
  that names the text and its configuration line; raw text that leaves
  words after a column's match (such as `;; -f` after a port) is an error
  too (the iptables back end writes it as it is).
* nftables text is given after `;;nft` at the end of a line of the rules,
  mangle, conntrack, snat and accounting files and of action and macro
  bodies (one `;;` part and one `;;nft` part per line, in either order),
  and in `NFT(<statement>)` in the ACTION column of the rules, mangle and
  conntrack files; both are new, and both are errors with
  `BACKEND=iptables`. Such text may not contain `$(` or a back-quote, must
  close its double quotes, may not end with a backslash and may have a `;`
  or `#` only inside double quotes. A configuration for both back ends
  selects its text with `?if $BACKEND eq 'nftables'`.
* The shipped DNSAmp action (one-question recursive DNS queries) matches
  with `-m u32`, which nftables does not have: with `BACKEND=nftables` it
  tests the same two 16-bit words of the UDP payload with nftables raw
  payload matches (`@th,80,16 0x0100 @th,96,16 0x0001`). Its iptables rule
  is unchanged. The other shipped actions and macros compile with both
  back ends, except AutoBL, IfEvent and Limit, which use the recent
  match's hit count.

**Not supported**

The compile stops with an error that names the configuration line and
says to set `BACKEND=iptables`:

* Targets: TTL and HL changes other than setting a value (`TTL(+n)`,
  `HL(-n)`: nftables cannot add to a header field); TOS with a mask that
  covers part of the DSCP or ECN field; ECN, CHECKSUM, ULOG, TARPIT,
  LOGMARK, ACCOUNT and IMQ; `CT --expevents` (nftables cannot set the
  events of an expectation) and `CT --timeout` (an nfct timeout policy is
  not an object of the table; set the timeouts with sysctl).
* Matches: the condition match (the SWITCH column); the physdev match
  (bport zones, the interface options that test bridge ports); the geoip,
  ipp2p and iface matches; the IPsec policy match on the mode, the
  protocol or `--strict` (the IPSEC column's `mode=`, `proto=` and
  `strict`, in the accounting, snat and other files and the ipsec zone
  options: nftables's ipsec expressions test only the reqid, the SPI and
  the tunnel addresses); the time match with `--monthdays`, `--kerneltz`
  or `--localtz`, or with `--contiguous`, weekdays and a time of day that
  passes midnight; the ipv6header match without `--soft`, or with headers
  other than hop, dst, route and frag; the recent match's `--hitcount`
  (nftables sets do not count), `--rttl` and `--mask`; the `nomatch`,
  `no-update-counters` and `no-update-subcounters` options and the packet
  and byte comparisons of a set reference.
* Other: arprules entries with both SOURCE and DEST (ARP between the ports
  of a bridge: the arp family has no forward hook); a comment or log
  prefix that nft strings cannot hold (above).
* A few rarely used options of matches that nftables could express are
  not written yet (`--tcp-option`, `--ctexpire`, `owner --socket-exists`,
  ...): the error then says "Not yet supported by the nftables back end".

## Intentional differences from Shorewall 5.2.9

These are deliberate fixes where the Perl compiler or the shell CLI is wrong,
or where its behaviour depends on chance.

* **IPv6 rtrules with an `interface:network` SOURCE** (for example
  `eth2:[2001:db8::]/64`, `eth2:[2001:db8::1]` or `eth2:<2001:db8::/64>`).
  Shorewall6 5.2.9 writes the raw column into the rule (`ip -6 rule add
  eth2:[2001:db8::]/64 ...`), which fails when the firewall starts.
  shorewallng writes `ip -6 rule add iif eth2 from 2001:db8::/64 ...`, as
  Shorewall does for IPv4, with the interface's physical name. The matching
  delete and stop (undo) commands use the same form.
* **`stop` and `clear` turn forwarding off with IP_FORWARDING=On.** A
  stopped or cleared firewall does not route: with IP_FORWARDING=On (the
  default), `stop` (and a failed start that stops the firewall) and
  `clear` (which stops the firewall on its way) write 0 to
  `/proc/sys/net/ipv4/ip_forward`, or for IPv6 to
  `/proc/sys/net/ipv6/conf/all/forwarding`, with both back ends.
  Shorewall 5.2.9 wrote 1 there on `stop` and `clear`, so a stopped
  firewall kept routing, limited only by `stoppedrules`, and a cleared one
  routed everything. With Off, both write 0, as before; with Keep they
  leave forwarding alone, as before. A consequence: the rules of
  `stoppedrules` that accept forwarded traffic (from one interface out of
  another, such as the samples' `LOC_IF` and `DMZ_IF` rules for traffic to
  the internet) pass nothing while the firewall is stopped; rules for
  traffic to and from the firewall itself still work. With Keep, and the
  sysctl set by other means, they work as before. The two- and
  three-interface samples' `stoppedrules` files say so.
* **Providers with `load=` but no `track` providers.** Shorewall 5.2.9
  crashes while compiling this configuration ("Can't use an undefined value as
  an ARRAY reference"). shorewallng compiles it.
* **`?SET @<digits>` in an action body** (for example `?SET @1 ...`).
  Shorewall 5.2.9 sets `@chain` instead of the numbered parameter: a regular
  expression match without groups resets Perl's `$2` before it is used.
  shorewallng sets the numbered parameter, as the statement intends.
* **The order of a zone's interfaces.** Perl orders them by hash order, which
  changes from one run to the next (except with `--test`, which sorts).
  shorewallng keeps the order of the interfaces file, so the same
  configuration always compiles to the same script.
* **Reporting commands.** `show chain <chain>` without `-t` lists the filter
  table's chain (5.2.9 runs `iptables -t  -L` and fails); `show log <regex>`
  shows the matching messages (5.2.9 ignores the regex) and IPv6 searches use
  the IPv6 pattern; IPv6 `show log`, `logwatch` and `dump` shorten the
  SRC= and DST= addresses only (5.2.9 runs its zero-shortening `sed` edits
  on the whole message, so the time `08:00:02` is shown as `08::2` and the
  MAC with `-m` as `02::::::2:...`); `show ipsec` exits 0 (5.2.9 exits 1 when the SAD is
  empty, the status of its final `egrep -v`); `dump extra` exits 2 like other
  usage errors (5.2.9 exits 0, the dumpfilter's status); IPv6 `show
  connections` without `conntrack` shows the kernel's table (5.2.9 tests a
  file that does not exist and prints nothing); `show event` without a name is
  "Missing argument"; only the log commands need a packet log (5.2.9
  requires a readable LOGFILE for every `show` run as root).

* **`shorewallng.conf` values read by both the compiler and the CLI.** The
  CLI reads them by the compiler's rules, which are the documented ones;
  Shorewall 5.2.9's shell CLI used narrower forms. Yes/no values are accepted in
  any case (`yEs`, `NO`) in MANGLE_ENABLED, WORKAROUNDS,
  SAVE_ARPTABLES, SAVE_IPSETS and DYNAMIC_BLACKLIST, and `no` in any case
  in TC_ENABLED is honoured by `dump`. AUTOMAKE takes what Shorewall
  5.2.9 takes (see the next item).
  MUTEX_TIMEOUT must be digits other than `0`: `0` and negative values,
  which the shell CLI took as "no locking", and signed forms such as `+5`
  are errors there too. The compiler rejects them as well. The ipset form of
  DYNAMIC_BLACKLIST is read by the compiler's grammar,
  `ipset[-only][,option...][:set[:level[:tag]]]`: the options come before
  the first colon (written after the set name they are part of its name),
  an unknown option or a fifth field is an error, and a level the compiler
  accepts (such as one ending in `,`) is accepted by the dynamic
  commands too. VERBOSITY, which only the CLI reads, is unchanged (`-1`, `0`,
  `1` or `2`).

* **The `in`/`out` prefix of the accounting IPSEC column is a plain
  prefix.** In the FORWARD section, an IPSEC value that starts with `in`
  or `out` takes that direction from it and the rest as the options, also
  when no separator follows: `outmode=tunnel` is `out` with `mode=tunnel`.
  Shorewall 5.2.9 took the direction only when `in` or `out` was a whole
  word (`out`, `out:mode=tunnel`, `out,mode=tunnel`) and refused
  `outmode=tunnel` ("IPSEC rules in the $asection section require that the
  value begin with 'in' or 'out'"). In the other sections (INPUT, OUTPUT,
  PREROUTING, POSTROUTING), which have their own direction, any value that
  starts with `in` or `out` is refused ("Invalid IPSEC (...)"); Shorewall
  5.2.9 refused only a whole word and passed the rest on, where no IPSEC
  option starts with `in` or `out`, so it failed there too, with another
  message. Values that Shorewall 5.2.9 accepts mean the same. The
  accounting file without sections takes no direction from the IPSEC
  column in either.

* **Dynamic commands.** `open`/`close` with protocol `1` (IPv4) take an
  ICMP type as the fourth argument; Shorewall 5.2.9 tests for protocol `6`
  there, so `open all all 6 22` (TCP) failed with an `--icmp-type` error.
  `blacklist` without a `timeout=` in DYNAMIC_BLACKLIST leaves the set's
  default timeout (5.2.9 passed a bare `timeout`, an ipset syntax error).
  `delete <iface>:<host> <zone>` uses the same ipset name as `add` (5.2.9
  turned every character of the name into `_`, so it always failed), and
  its messages name the host and zone (5.2.9: "Unable to delete host  to
  zone", "deleted from to zone"). `close <number>` reads `iptables -L -n`
  (no name lookups; 5.2.9 resolves every address in the dynamic chain).
  `add`, `delete` and the listing of a dynamic zone's sets do not run
  5.2.9's ipset version probe (creating and destroying a scratch set
  `fooX<pid>` to choose between `ipset` and `ipset -n`); the ipset 6+
  form is used.
  The address arguments of `drop`, `reject`, `logdrop`, `logreject`,
  `allow`, `blacklist`, `add` and `delete`, and the source and
  destination of `open` and `close`, must each be an address or a
  network (`address/length`) of the command's family, or (except for
  `open` and `close`) a range (`low-high`); anything else, such as a host
  name or a comma-separated list, is an error ("... is not an IPv4
  address, network or range", exit status 1) before any tool runs, with
  either back end. 5.2.9 passed the text on to iptables or ipset, which
  also took host names. A prefix length with a leading zero (`10.0.0.0/010`;
  `/0` itself is fine) is refused too: 5.2.9 passed it on as written, and
  iptables, ipset and nft read it as octal (`/010` is a /8). A host list
  of `add` or `delete` with white space in it is an error ("Invalid host
  list ...: white space is not allowed", exit status 1), where 5.2.9
  warned "invalid comma-separated list" and went on with the trimmed
  hosts; an empty host list is "Missing host list", and
  `<interface>:<hosts>` without a zone "Missing zone" (exit status 1),
  where 5.2.9 succeeded without doing anything. The protocol and port
  arguments of `open` and `close` may contain only letters, digits and `-_.` (ports also
  `,:/`). With `BACKEND=nftables`, the arguments of `iptrace` and
  `noiptrace` may not contain `;`, `{`, `}`, `"`, `#` or control
  characters, since nft reads the rule as command text.

* **params and `shorewallng.conf` values in the generated script.** The
  variables of the `params` file, and the `shorewallng.conf` values that
  the script sets (such as PATH, LOCKFILE, MODULESDIR,
  IPTABLES, IP, TC, IPSET and RESTOREFILE), are written into the script
  quoted, so the script gets exactly the configured value. A back-quote,
  `$(...)` or `$VAR` in such a value is no longer run or expanded when the
  firewall starts, and `&`, `;` or a `'` no longer breaks the script.
  Shorewall 5.2.9 wrote some of these values unquoted, and a `"` inside a
  quoted params value became `\"` (so `QUOTED='it"s'` in params gave the
  script `it\"s`). What to do: if a value relied on being run or expanded
  when the firewall starts, compute it in the `init` user exit instead.
  The state files that the script writes (`zones`, `policies`, `marks`,
  `proxyarp`/`proxyndp` in VARDIR) are also written as they are, without
  expansion. With BACKEND=iptables, the names of the nfacct objects of an
  `NFACCT(...)` entry are written as single-quoted shell words (`$NFACCT add 'cnt2!'`);
  Shorewall 5.2.9 wrote them bare. For the names nfacct takes, this changes
  nothing.

* **`compile` and `check` check the generated script's shell syntax.**
  They run `$SHOREWALLNG_SHELL -n` (`/bin/sh -n` when SHOREWALLNG_SHELL is not
  set or not executable) on the script. A syntax error, for example in a
  user exit such as `init` or `started`, makes them fail (exit status 1)
  with the script line and, where it comes from a user exit, an INCLUDEd
  file or `lib.private`, that file; `compile` then writes no script.
  Shorewall 5.2.9 compiled such a configuration, and the firewall failed
  when it started. `check` now also generates the whole script in memory,
  so a configuration that fails only while the script is generated fails
  `check` too.

* **Rule comments and log prefixes appear exactly as written.** The text
  of `?COMMENT` lines (and `comment=` column pairs) and the log prefixes
  built from LOGFORMAT and log tags are escaped in the generated script,
  so `iptables -L` and the log show them literally. A `"` no longer ends
  the comment early (in Shorewall 5.2.9 it broke the iptables-restore
  input, and the whole ruleset failed to load), and a back-quote or
  `$(...)` in a comment is no longer run as a command when the firewall
  starts. A `$VAR` in a comment, which Shorewall 5.2.9 expanded when the
  firewall started, now stays as written. What to do:
  if a comment relied on such an expansion, write the value into the
  comment itself.

* **Interface names.** The name of an actual interface in the interfaces
  file (the `physical=` name, or the INTERFACE column when there is no
  `physical=`) may contain only letters, digits, `.`, `_` and `-`, with
  `+` only as its last character (a wildcard), may not be `.` or `..`, and
  may be at most 15 bytes long, the kernel's limit. Shorewall 5.2.9 also
  accepted other characters, which reached `ip` and `tc` commands and
  `/proc` paths in the script (`physical=eth$(id)`), and longer names and
  `.`/`..`, which the kernel rejects. Such a name is now an error at its
  line of the interfaces file (exit status 1). What to do: use the
  interface's real name; a logical name with other characters can still be
  given a `physical=` name.

  The same rule applies to the interface names in every other file:
  the INTERFACE columns of tcdevices (also IFB devices and the
  `number:interface` form), tcinterfaces, tcpri, providers (and its COPY
  list), proxyarp and proxyndp (also EXTERNAL), routes (DEVICE), rtrules
  (SOURCE), maclist, nat, netmap and ecn, the interfaces in the SOURCE and
  DEST columns of the rules, blrules, snat, mangle, secmarks, conntrack,
  accounting, stoppedrules and arprules files, and `&interface` address
  variables. A name defined in the interfaces file is accepted as it is
  (also a logical name); a name matched by a wildcard entry (`ppp0` for
  `ppp+`) is checked by the physical name it stands for, and any other
  name as written. Shorewall 5.2.9 wrote such names unquoted into `tc`,
  `ip` and iptables commands of the script (for example a tcdevices entry
  `ifb0|reboot`), where the shell could run part of them or fail on them.
  Such a name is now an error at its line (exit status 1). What to do: use
  the interface's real name.

* **Raw iptables text is checked.** The text after `;;` (in the rules,
  blrules, snat, mangle, conntrack and accounting files and in macros and
  actions) and the text of `IPTABLES(...)` and `IP6TABLES(...)` go into
  the ruleset as written, inside a here-document that the shell expands
  before iptables-restore reads it. Shorewall 5.2.9 therefore ran a
  `$(...)` or back-quoted command in such text when the firewall started,
  and an unbalanced quote or a backslash at the end broke the ruleset
  load. Such text is now an error at its line (exit status 1): `$(`
  (also `$((`), a back-quote, a `"` or `'` that is not closed (inside
  double quotes a backslash escapes the next character), or a backslash at
  the end of the text. `$NAME` and `${NAME}` are allowed: they are
  replaced when the file is read, as in Shorewall 5.2.9, before the check.
  What to do: write the value itself into the text, or set it in the
  params file and use `$NAME`.

* **Stricter IP addresses.** Addresses, networks and ranges in the
  configuration files are read by the Rust standard library's address
  parser (`std::net`), which rejects some forms Shorewall 5.2.9 accepted
  and passed on as written:
  * an IPv4 octet with a leading zero, such as `010.1.1.1`, `192.168.01.0/24`
    or `1.2.3.04` (`00` too). Programs differ on whether `010` means 10 or
    8 (octal), so such an address may not mean what it seems;
  * the same in the IPv4 part of an IPv6 address, such as `::ffff:01.2.3.4`;
  * IPv6 forms that are not valid addresses: `:::` (`:::1.2.3.4`),
    anything after an embedded IPv4 address (`::1.2.3.4::`), and `::` after
    all eight groups (`1:2:3:4:5:6:7:8::`).

  Such an address is now an error (exit status 1) that names it and gives
  the reason, for example "Invalid IP Address (010.1.1.1): leading zeros
  are not allowed in an IPv4 address". It is never looked up as a host
  name. What to do: write the octet without the leading zero
  (`10.1.1.1`); if a leading zero was meant as octal, write the decimal
  value.

* **The lock (LOCKFILE, MUTEX_TIMEOUT).** When MUTEX_TIMEOUT runs out,
  the CLI now fails with "Can't lock <file>" (exit status 1) and changes
  nothing. Shorewall 5.2.9 did so only with procmail's `lockfile`
  installed; without it, it printed "Giving up on lock file" and went on
  without the lock, at the same time as the holder. The CLI also takes the
  lock before it compiles into `$VARDIR/.start`, `.restart` or `.reload`
  (Shorewall compiled first), so two commands cannot write the same file.
  The lock itself is taken without the races of the shell version: the PID
  file is never seen empty (it is written under another name and then
  linked into place); an empty lock file, which the shell version leaves
  for a moment while it takes the lock, is removed as stale only if it is
  still empty after a second; and in the flock form (busybox `lock`) the
  lock file is never removed. The generated script's own lock (lib.common
  `mutex_on`, used by `enable`, `disable`, `reenable`, `up` and `down`)
  fails the same way: when MUTEX_TIMEOUT runs out, the script prints
  "ERROR: Can't lock <file>", sends the same message to the system log
  (daemon.err) and exits 2 without changing the firewall. Shorewall 5.2.9
  went on without the lock there; with busybox `lock` (OpenWrt) it waited
  for ever, and with procmail's `lockfile` it failed through its fatal-error
  path, which stops or restores the firewall while the holder is changing
  it. The script now tries busybox `lock -n` once a second until
  MUTEX_TIMEOUT. On OpenWrt this means that an interface event (the
  hotplug script's `enable` or `disable`) that arrives while another
  command holds the lock for longer than MUTEX_TIMEOUT is not applied; the
  failure is in the system log (`logread`). What to do: if a command fails
  with "Can't lock", find the command that holds the lock (its PID is in
  the lock file) and wait for it, or raise MUTEX_TIMEOUT; after such a
  failure on OpenWrt, run the `enable` or `disable` again by hand.

* **`?BUILTIN` outside action files is an error** ("?BUILTIN is only allowed
  in action files"), at its line, in every file: `shorewallng.conf`, the
  zone, rule and other configuration files, macros, INCLUDEd files and user
  exits. In an inline action used from the `mangle` or
  `snat` file it is an error at its line too ("?BUILTIN in an inline action
  used from the snat file is not supported yet"): the built-in actions are
  written for the filter table. Other action files run it.
* **IPv6 `icmp` with a type number warns.** In an IPv6 configuration,
  `icmp` means `ipv6-icmp` (as in Shorewall 5.2.9), so `ACCEPT loc $FW icmp
  8` matches ICMPv6 type 8, not an echo request. Such rules still compile
  as written; each line with `icmp` and a type number now warns once. Use
  `ipv6-icmp` with an ICMPv6 number, or a type name. An IPv6 `CONFIG_PATH`
  that lists `/usr/share/shorewallng` without `/usr/share/shorewallng/ipv6`
  before it also warns, since the IPv4 versions of macros such as Ping
  (`icmp 8`) are then used.
* **`compile` overwrites only compiled scripts.** Shorewall 5.2.9 replaced
  any executable file at the output path. shorewallng replaces an existing
  file only if it is executable, starts with `#!` and has the "Compiled
  firewall script generated by shorewallng" header in its first five lines.
  A script that Shorewall compiled is not replaced. Otherwise
  compile fails with exit status 1 and leaves the file alone. The script is
  also written more safely: through a new temporary file that only its
  owner can read (`O_EXCL`, so a symbolic link planted at its name is never
  followed), synced to disk before it is renamed into place. What to do:
  remove the file or choose another output path.
* **AUTOHELPERS defaults to No.** Shorewall 5.2.9 treated a missing or
  empty AUTOHELPERS as Yes: the shipped `conntrack` file then attaches every
  available helper to its standard port on all interfaces. shorewallng
  treats it as No, and all its templates and samples set No: only the
  macros (`FTP`, `SIP`, ...), the HELPER column and your own `conntrack`
  entries attach helpers. Traffic that only a policy accepts (`loc net
  ACCEPT`) therefore gets no helper, which active FTP, PPTP and SIP through
  NAT need. An explicit Yes or No means what it did. What to do: see
  MIGRATION.md, section 7.
* **IGNOREUNKNOWNVARIABLES defaults to No.** Shorewall 5.2.9's code
  treated a missing IGNOREUNKNOWNVARIABLES line as Yes, although its man
  page and templates say No: an undefined `$NAME` in a configuration line
  then expanded to nothing, which can widen a rule (`ACCEPT net $FW tcp
  $WPORT` with WPORT undefined accepts all TCP). Without the line, an
  undefined variable is now an error at the line that uses it ("undefined
  shell variable ($WPORT)", exit status 1), and so is an action parameter
  that was not passed and has no default ("undefined parameter ($2)").
  `?IF`/`?ELSIF` tests are not affected: an undefined variable there is
  still false. Configurations that set the option are unaffected. What to
  do: define the variable in `params`, or set IGNOREUNKNOWNVARIABLES=Yes to
  keep the old behaviour.
* **Unknown names in shorewallng.conf are errors; the file itself is
  always strict.** Shorewall 5.2.9 ignored a name that is not an option
  with the warning "Unknown configuration option (X) ignored", so a typo
  such as `BLACKLIST_DISPOSITON=DROP` silently left the default in force,
  and a user variable set there (`MYFEATURE=Yes`) was dropped. Now the
  commands that compile (`check`, `compile`, `start`, `restart`, `reload`,
  `try`, `safe-*`) fail with "Unknown configuration option
  (BLACKLIST_DISPOSITON); did you mean BLACKLIST_DISPOSITION?" when an
  option is spelled almost the same, or "...; to define your own variable,
  put it in params or the environment" otherwise (exit status 1). The other
  commands (`stop`, `clear`, `status`, `show`, ...) show the same message as
  a warning and go on, so a typo never blocks recovery. Also,
  IGNOREUNKNOWNVARIABLES takes effect only once `shorewallng.conf` has been
  read: an undefined `$NAME` in a value of `shorewallng.conf` itself is
  always an error, wherever the option's line is (in Shorewall 5.2.9 a
  setting earlier in the file applied to the lines after it, and even a raw
  `No` counted as Yes there). What to do: run `shorewallng check` after
  every upgrade and edit; fix each name it reports, and move your own
  variables to `params` or the environment.
* **A log tag on SFILTER_LOG_LEVEL and LOGALLNEW is used.** Shorewall
  5.2.9 accepted `SFILTER_LOG_LEVEL=info:tag` and `LOGALLNEW=info:tag` but
  dropped the tag. shorewallng puts it into the log prefix of the rules
  those options create, as for the other log level options (for example
  `SFILTER_LOG_LEVEL=info:spoof` gives the prefix `sfilter DROP spoof`
  with the default LOGFORMAT). Log parsers
  that match those prefixes may need updating; without a tag nothing
  changes.
* **Values in shorewallng.conf are bare, "double-quoted" or
  'single-quoted'.** Shorewall 5.2.9 read values loosely: `RESTOREFILE=say"hi"`
  gave `hi` (the text before the quotes was lost), and
  `RESTOREFILE='say "hi"'` kept the single quotes as part of the value.
  shorewallng accepts three forms: a bare value with no white space and no
  quotes (variables expanded), a value wholly in double quotes (variables
  expanded; `\"` stands for `"`, the only escape), and a value wholly in
  single quotes (taken as written, so `'say "hi"'` is `say "hi"`). Anything
  else (partly quoted text, a quote that is not closed, text after the
  closing quote, white space in a bare value) is an error at its line that
  names the option and shows the accepted forms. What to do: quote the
  whole value, for example `SUBSYSLOCK="/var/lock/it's"`.
* **Capabilities cannot be tested in shorewallng.conf.** Shorewall 5.2.9
  read the capabilities file before `shorewall.conf` (and, as root without
  one, probed a capability when it was first tested), so `?IF __NAME`,
  `?IF $NAME` and the other preprocessor expressions could test a
  capability there. shorewallng reads or probes the capabilities after
  `shorewallng.conf`, because they depend on its settings: BACKEND (which
  capabilities answer a test), CONFIG_PATH (where the capabilities file is
  found) and the paths of the programs that the probe runs. A capability
  tested in `shorewallng.conf` is an error at its line: "the capability
  NAME cannot be tested in shorewallng.conf: ...". `?COMMENT` is not
  allowed in `shorewallng.conf`, as in Shorewall 5.2.9, and a `$NAME`
  capability in an option's value is an undefined variable there in both.
  The other configuration files see the capabilities as before. What to
  do: move the test to the file whose entries depend on it.
* **HELPERS takes only the documented helper names.** Some kernels register
  the FTP, IRC, SANE, SIP and TFTP helpers as `ftp-0`, `irc-0` and so on.
  Shorewall 5.2.9 accepted those names in HELPERS and then always failed
  ("unknown capability (FTP_0_HELPER)"). shorewallng refuses them with
  "unknown Helper (ftp-0); use ftp". The plain name works with either
  kernel: the compiler uses `ftp-0` where the kernel registered that name.
  What to do: write `ftp` instead of `ftp-0`.
* **`show capabilities` labels.** The labels Shorewall 5.2.9 misspelt are
  corrected: `Extended Multi-port Match (XMULTIPORT)`, `Enhanced Multi-port
  Match (EMULTIPORT)`, `IP range Match (IPRANGE_MATCH)` and `NFAcct Match
  (NFACCT_MATCH)`. Scripts that search the output for the old labels need
  updating.
* **Capabilities of both back ends.** `show capabilities`, `dump` and
  `show -f capabilities` also report `IPTABLES_AVAILABLE` (`None` without an
  iptables program) and, after the iptables part, the nftables
  capabilities (`NFT_AVAILABLE`, `NFT_VERSION`, `NFT_CONNLIMIT`, ...),
  probed with `nft --check` whatever BACKEND says. The conntrack helpers
  (`FTP_HELPER`, ...) are probed with nft when it can be used and with
  iptables otherwise. `show capabilities` works as root without an
  iptables program. A capabilities file without the nftables part still
  works with `BACKEND=iptables`; with `BACKEND=nftables` it is an error.
  The new names are capabilities, so `$NFT_...` and `$IPTABLES_AVAILABLE`
  in the configuration do not come from the environment. What to do:
  with `BACKEND=nftables`, write the capabilities file again
  (`shorewallng show -f capabilities`).
* **RPFILTER_DISPOSITION takes only DROP and A_DROP.** The `rpfilter`
  checks run in the mangle table, which cannot reject a packet. Shorewall
  5.2.9 documented REJECT and A_REJECT and accepted them in
  `shorewall.conf`, then failed with "Unknown rule target (reject)" on any
  configuration with an `rpfilter` interface. shorewallng refuses them
  when it reads the configuration: "RPFILTER_DISPOSITION=REJECT is not
  possible: the rpfilter checks run in the mangle table, which cannot
  reject a packet; use DROP". What to do: use DROP (or A_DROP).
* **A loopback zone can be assigned to `lo` in the interfaces file**
  (`lb lo -` with `lb loopback` in the zones file), as the zones man page
  describes. Shorewall 5.2.9 always refused it with "The '' interface may
  not specify the 'routeback' option", because it counted the `routeback`
  option that it sets by default on every interface. shorewallng refuses
  only the options written in the OPTIONS column, and names the interface
  in the message. Traffic from the firewall to itself then goes through
  the `$FW`-to-loopback-zone rules on the way out and the
  loopback-zone-to-`$FW` rules on the way in, each with its own policy;
  `$FW` to `$FW` rules are ignored with a warning.
* **DNAT, REDIRECT and conntrack rules from a loopback zone take effect.**
  Shorewall 5.2.9 jumps to them from the PREROUTING chains (matching
  `-i lo`), but a looped-back packet already has its connection there, so
  they never applied. shorewallng jumps to them from the OUTPUT chains of
  the nat and raw tables (matching `-o lo`), where the firewall sets up
  the connection.
* **IPv6 addresses with an IPv4 part, and the forms Shorewall 5.2.9
  rejected.** Every valid IPv6 address is accepted, including `::` for a
  single group of zeros at the start (`::2:3:4:5:6:7:8`) and `::` directly
  before an IPv4 part (`64:ff9b::192.0.2.1`, the NAT64 form). Shorewall
  5.2.9 rejected these, or looked them up as host names where names are
  allowed. Where they were looked up (DEFER_DNS_RESOLUTION=No), the ruleset
  now has the address as written instead of the resolver's form of it; the
  address is the same.
  * IPv6 ranges are checked by the addresses' values. Shorewall 5.2.9 read
    an IPv4 part as a single group of value 0, so it rejected
    `::ffff:192.0.2.1-::ffff:192.0.2.9` and accepted ranges such as
    `::0.0.0.5-::3`, whose high address is the lower one. Such a range is
    now "Invalid IPv6 Range"; what to do: swap the two addresses.
  * IPv6 traffic-shaping filters (tcfilters) on an address or network
    with an IPv4 part now match that address. Shorewall 5.2.9 wrote a
    u32 filter (`match ip6 src 0:0:0:0:0:0:ffff:192.0.2.1/128`) that `tc`
    cannot read, and a basic filter (BASIC_FILTERS=Yes) that compared the
    wrong values. shorewallng writes the address as eight groups
    (`0:0:0:0:0:ffff:c000:201/128`) and compares its real value.
  * The IPsec options `tunnel-src` and `tunnel-dst` (zones file, snat and
    accounting IPSEC columns) take an address or a network of the
    configuration's family, without brackets. Shorewall 5.2.9 checked
    them only roughly (it accepted `999.999.999.999`, which failed when
    the ruleset was loaded, and no IPv6 network or IPv4 part); such a
    value is now an error at its line.
* **Basic traffic-shaping filters on a network match it
  (BASIC_FILTERS=Yes).** The kernel compares (packet data & mask) with the
  value. Shorewall 5.2.9 wrote each full 32-bit word of an IPv6 address
  with the mask `0xffffff` (the top byte left out of the data, not out of
  the value), and kept the host bits of a network written with them
  (`10.1.2.3/8`) in the value, in both families; such filters never
  matched (shown with tc in a network namespace). shorewallng writes a
  full word with the mask `0xffffffff` and clears the host bits in the
  value (`cmp( u32 at 16 mask 0xff000000 eq 0x0a000000 )`), so the filters
  match the network. Filters on ports, ipsets and a plain IPv4 network
  are unchanged.
* **Basic traffic-shaping filters with a PROTO or a TOS match
  (BASIC_FILTERS=Yes).** Shorewall 5.2.9 read the protocol as `u8 at 6`
  and the TOS as `u16 at 1 mask <mask>` in both families. In an IPv4
  header offset 6 is the fragment field and the low byte of the 16 bits at
  offset 1 is part of the total length; in an IPv6 header those 16 bits
  are traffic-class and flow-label bits. So an IPv4 filter with a PROTO
  (and so every IPv4 filter with ports) and every filter with a TOS never
  matched (shown with tc in a network namespace). shorewallng reads the
  IPv4 protocol at offset 9 (`cmp( u8 at 9 mask 0xff eq 6 )`), the IPv4
  TOS byte at offset 1 (`cmp( u8 at 1 mask 0xfc eq 0x10 )`) and the IPv6
  traffic class, bits 4 to 11 of the 16 bits at offset 0
  (`cmp( u16 at 0 mask 0x0fc0 eq 0x0100 )`), with the TOS value masked as
  the kernel compares it. The IPv6 next header was read at offset 6, which
  is right, and is unchanged.
* **Basic traffic-shaping filters with a SOURCE PORT and a DEST PORT match
  the source port (BASIC_FILTERS=Yes).** Shorewall 5.2.9 wrote the source
  port of such a filter as `eq 0xsport`, which tc reads as 0: the filter
  compared the masked source port with 0, so a single source port never
  matched and a range such as `1024:65535` matched the ports outside it
  (shown with tc in a network namespace). shorewallng writes the port's
  value (`cmp( u16 at 0 layer 2 mask 0xffff eq 0x03e8 )`), in both
  families. A filter with only a SOURCE PORT was right and is unchanged.
* **An empty port list in the tcfilters file is an omitted column.**
  shorewallng's alternate syntax accepts an empty value (`dport=""`),
  which Shorewall 5.2.9 refuses ("Mismatched_quotes"). An empty DEST PORT
  or SOURCE PORT list now adds no port match, so `udp ; dport="" sport=22`
  is a filter on the source port.
* **The ipset flags of a set in the tcfilters file give the ematch's
  directions (BASIC_FILTERS=Yes, BACKEND=iptables).** `+set2[dst]` and
  `+[set1,set2[dst]]` match the set `set2` with the direction `dst`, and
  any list of one to six flags (`[src,dst,src]`) is the ematch's list of
  directions. Shorewall 5.2.9 took only pairs of flags: with one, three or
  five it kept the flags in the set name (`ipset(set2[dst] dst)`): the
  filter looked in a set named `set2[dst]`, which the run-time loop
  creates empty ("ipset set2[dst] does not exist; creating it"), and so
  never matched (shown with tc and ipsets in a network namespace); with
  four it used the last two. Pairs (`[src,dst]`) and counts (`[2]`)
  are unchanged.
* **Combining three or more identical chains (OPTIMIZE category 8).** A
  chain that has been combined into another is gone: it takes no further
  chains and is not combined a second time. Shorewall 5.2.9 let it do
  both, so with three or more identical chains it renamed chains that held
  no rules any more (the `~comb` numbers had gaps), and a zone pair whose
  policy chain had been combined that way could lose its policy chain,
  depending on the order in which it walked its tables (the `policies`
  state file then listed the pair without "using chain"). Such
  configurations now number the combined chains `~comb0`, `~comb1`, ...
  without gaps in each table, and every zone pair names the chain that
  holds its policy. The rules are the same; only `~comb` names change.
* **OPTIMIZE category 16 merges only plain port lists.** Adjacent rules
  whose `--dport` match carries more options after the port (the TPROXY
  rules of the mangle file: `--dport 81 ! --tcp-flags FIN,SYN,RST,ACK
  SYN`) are no longer merged into one multiport rule. Shorewall 5.2.9
  merged them into `-m multiport --dports 81 ! --tcp-flags
  FIN,SYN,RST,ACK SYN,82 ! --tcp-flags ...`, which iptables-restore refuses,
  so the start failed. Such rules now stay separate.
* **Option rules are not repeated in a shared zone chain.** When several
  interfaces of a zone have the same option rules (for example the jump to
  `tcpflags` of the `tcpflags` option) and their zone pairs share one chain
  (a policy chain such as `all-all`), Shorewall 5.2.9 put the rules at the
  head of that chain once per interface, so a packet passed them several
  times in a row. shorewallng puts them there once. The rule set has fewer
  rules; what it accepts and drops is the same.
* **The optimizer leaves the chains that are referred to by name alone.**
  The chains that the run-time commands, miniupnpd or Docker refer to by
  name are `logdrop`, `logreject`, `reject`, `dynamic`, `UPnP`,
  `forwardUPnP`, `MINIUPNPD-POSTROUTING`, `SHOREWALLNG` and the chains whose
  names start with `DOCKER`. OPTIMIZE category 8 never combines them with
  another chain, in either direction, so they are never renamed
  `~comb<n>`; category 4 never deletes them, never copies their rules into
  the chains that end with a jump to them, and never replaces them by
  their only rule. Shorewall 5.2.9 could do all of these. Its category 8
  combined a DROP policy chain without a log level into `logdrop` (with
  the classic DYNAMIC_BLACKLIST and no BLACKLIST_LOG_LEVEL) and renamed it,
  so the `logdrop` command failed; it combined `forwardUPnP` with the
  chain of a second use of the action with a log level and renamed it, so
  miniupnpd found no `forwardUPnP` chain and `reload` saved none of its
  rules; and its category 4 copied the
  rules of `reject` (which has few) into every chain ending with a jump to
  it and deleted `reject` when nothing else jumped to it, so the `reject`
  command failed (its documentation says that `reject` is not copied).
  shorewallng's rule sets therefore have a `reject` chain and jumps to it
  where 5.2.9's had its rules copied, a `logdrop` chain next to an
  identical policy chain, and so on; what they accept and drop is the same.
* **Capability probing.** When the compiler probes the kernel (no
  capabilities file):
  * It finds out once whether iptables accepts `-w SECONDS` and then runs
    every probe command with `-w 10`, so iptables waits up to 10 seconds
    for the xtables lock; an iptables without it is run again every 100 ms
    for up to 10 seconds. A probe that still cannot get the lock fails the
    compile ("Can't determine the capabilities: ... could not get the
    xtables lock within 10 seconds"). Shorewall 5.2.9 retried for ever. The CLI's `drop`, `reject`, `blacklist` and the like use the same
    10-second wait when they check for the `dynamic` chain.
  * The probe commands run iptables, ipset, nfacct, tc, ip and arptables
    directly, without a shell, so IPTABLES and the other program settings
    may contain spaces or shell characters.
  * SIGINT, SIGTERM and SIGHUP are held back while scratch objects exist;
    one that arrives stops the probe, the scratch chains (in every table),
    the scratch ipset and the nfacct object are removed, and the signal
    then takes effect. An internal error (exit status 70) removes them the
    same way. Shorewall 5.2.9 leaves them behind.
  * A capability that a capabilities file does not list is probed when it
    is first needed (as root), with scratch objects of its own; Shorewall
    5.2.9 took it as absent. If that probe
    fails, the compile fails with the probe's error.
  * What to do: nothing, normally. If a compile fails because the xtables
    lock is held, find the program that holds it (another firewall tool, a
    container runtime) and run the command again, or compile with a
    capabilities file (`shorewallng show -f capabilities`). To keep a
    capabilities file from probing at all, regenerate it with the current
    version so that it lists every capability.
* **Environment variables in the configuration.** As in Shorewall 5.2.9, the
  configuration sees the
  environment shorewallng was started with: `$NAME` in the configuration
  files, in `shorewallng.conf` values, in `?IF`/`?ELSIF` and in `params`
  (both its direct reader and the `/bin/sh` fallback), so `WAN_HAS_IP=1
  shorewallng restart` with `?IF $WAN_HAS_IP` in the rules works. Built-in variables (CONFDIR,
  SHAREDIR, VARDIR, PRODUCT, CONFIG_PATH, FW, SW_DBL_IPSET, SW_DBL_TIMEOUT)
  and params come first, and an environment variable named like an option
  or a capability is not visible to the configuration files, so
  `AUTOHELPERS=No shorewallng restart` does not change the option. See
  "Where variables come from" in shorewallng-params(5).
  * In the `params` shell fallback, a variable counts as set by params
    only when the file creates it or changes its value, so inherited
    variables (PATH under systemd, sudo or a login shell) are not taken
    for params. The reserved-name error names the line of the assignment
    (only the file when no `NAME=` line assigns it).
  * AUTOMAKE: the compiled script records in its header the environment
    variables the compile looked up (with their values, or as not set), and
    AUTOMAKE compiles again when one of them changed. A configuration that
    runs shell code at compile time (a params file that needs the shell,
    `?BEGIN SHELL`, `SHELL`) is compiled on every start, restart and
    reload. At VERBOSITY 1 or more the command says why. Shorewall 5.2.9
    compared only file times. A script whose configuration reads no
    environment variable has no such line.
  * `/etc/default/shorewallng` (`shorewallng6`): the SysV init script
    exports every variable it sets, as the systemd unit
    (`EnvironmentFile=`) does, so the configuration can use them.
  * The programs whose output the CLI and the compiler read (ip, iptables,
    ipset, conntrack, tc and the like; not `date`) run with `LC_ALL=C`. The
    generated script and the user exits still inherit the environment
    unchanged, including the `IPTABLES=... shorewallng start` override.
  * `check` and `compile` run shell code from the configuration, and the
    result can depend on the caller's environment (init system, root
    shell, sudo, hotplug script). What to do: test a change with the boot
    environment (`env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin shorewallng
    check`), and set the variables that matter explicitly, in
    `/etc/default/shorewallng` or on the command line. A configuration that
    relied on an environment variable being invisible (for example a
    `?IF $HOME` test) must be checked.
* **The IPv4 mangle file's DSCP column is named `dscp`** in the
  column=value form, as in the IPv6 file and as the column heading and
  the man page say. Shorewall 5.2.9 named it `scp` in its IPv4 column
  list only (a typo; its IPv6 list has `dscp`), so `MARK(1):P - - ;
  dscp=CS1` was "unknown column (dscp)" for IPv4. This corrects that
  defect. `scp=` is an error whose message names `dscp=`, in both
  families (see section 7 of [MIGRATION.md](MIGRATION.md)).
* **A `nodbl` host and the blacklisting of other interfaces.** With
  ipset-based dynamic blacklisting (DYNAMIC_BLACKLIST=ipset...), Shorewall
  5.2.9 forgets the set once it has written the rules of an interface with
  a single `nodbl` host, so every interface after that one in the
  interfaces file gets no ipset blacklisting rules: an administrator who
  exempts one management host loses blacklisting elsewhere, without a
  message, and the result depends on the order of the interfaces.
  shorewallng writes the rules of every interface with the `dbl` option;
  the `nodbl` host is excluded on its own interface only.
* **The USER column of a mangle inline action's invocation.** Shorewall
  5.2.9 merges every column of the invocation with the body's except USER,
  which it merges with itself (a typo: `merge_macro_column( $muser, $muser
  )`), so `myinline:O - - tcp 22 - root` writes `-j MARK` without
  `-m owner --uid-owner 0`, for every user's traffic. This corrects that
  defect: the invocation's USER applies, as a non-inline action's does.
* **The chain suffix of a conntrack ACTION and a protocol list.** In a
  `?FORMAT 3` conntrack file, Shorewall 5.2.9 removes the `:O`, `:OP` or
  `:PO` suffix from the ACTION inside its loop over the PROTO list, so
  only the first protocol goes to the chains the suffix names; the others
  go to PREROUTING (`NOTRACK:O - - tcp,udp 53` leaves the firewall's own
  UDP traffic tracked and untracks forwarded UDP traffic instead).
  shorewallng reads the suffix once, and every protocol of the list goes
  to the chains it names.
* **A `tproxy` provider and BALANCE_PROVIDERS=Yes.** Shorewall 5.2.9 takes
  away the default `balance` of a `tproxy` (or `local`) provider only when
  USE_DEFAULT_RT=Yes, so with BALANCE_PROVIDERS=Yes and USE_DEFAULT_RT=No
  the provider joins the balanced default route (`via <gateway> dev eth0
  nexthop dev lo weight 1`), which `ip route` refuses: the start fails and
  the firewall is left stopped. Its man pages say that such a provider
  takes no part in balancing; shorewallng leaves it out in every case.
* **A masked destination MAC address in the arprules file.** Shorewall
  5.2.9 writes `--destination-mac <address>/mask`, the word `mask` instead
  of the mask (a typo: `$destmac $invert$addr/mask` lacks a `$`), which
  arptables refuses at start. This corrects that defect: the mask is
  written, as it is for the source MAC.
* **Early inline matches after a blank.** Shorewall 5.2.9 recognizes the
  `+` that puts the inline matches of a rules, mangle or snat entry before
  its other matches with the pattern `^s*\+` (a typo for `^\s*\+`), so
  `;; +-m length --length 200` writes a literal `+-m length ...` into the
  rule, which iptables-restore refuses. This corrects that defect: blanks
  before the `+` are allowed.
* **A zone with an IPsec sub-zone (a super zone) and outgoing traffic.**
  Shorewall 5.2.9 leaves out the IPsec policy match of such a zone on
  incoming traffic but adds `--pol none` on outgoing traffic, because its
  outgoing test reads the zone's options instead of the zone (a typo:
  `$optionsref->{super}` is never set). With `vpn:loc ipsec`, encrypted
  traffic from a loc host outside vpn's hosts is accepted as loc, and the
  replies to it do not match loc on the way out. This corrects that
  defect: neither direction has a policy match.
* **An snat action with a log level and a list of interfaces.** Shorewall
  5.2.9 clears the log level of an action invocation after the first
  interface of the DEST column and does not restore it, so
  `mysnat:info 192.168.9.0/24 eth0,ppp0` logs on eth0 only, while the same
  rule on two lines logs on both. shorewallng gives each interface of the
  list the same rule.
* **PROTO, DPORT and SPORT in the netmap file.** Shorewall 5.2.9 validates
  these columns, computes their matches and never adds them to the NETMAP
  rule, so a line that names `tcp 80` maps every protocol and port,
  without a message; its man page says only packets of that protocol are
  mapped. shorewallng adds the matches, so the line maps what it names
  (see section 7 of [MIGRATION.md](MIGRATION.md)).
* **A hosts entry on an unmanaged interface** is an error that names the
  interface. Shorewall 5.2.9 meant to refuse it ("Unmanaged interfaces may
  not be associated with a zone"), but its check reads an attribute that
  is never set, so the line was accepted and the generated rules refer to
  chains that do not exist. This corrects that defect.
* **A second `=` in an interface option** is an error that names the
  option. Shorewall 5.2.9 splits `name=value=more` at every `=` and keeps
  the first two parts, so `mss=1400=routeback` (a comma left out) loses an
  option without a message. No interface option takes a value that
  contains `=`.
* **A run-time port variable in the tcfilters file** (`%{name}` in DPORT
  or SPORT) is an error. Shorewall 5.2.9 computes the filter's port from
  the variable's text and writes port 0, a filter that matches nothing, so
  the traffic never reaches its class and nothing says why; a tc filter
  cannot read a shell variable.
* **INCLUDE in a user exit** is split at white space. Shorewall 5.2.9
  splits the line at single spaces, so an indented `  INCLUDE foo` (as in
  the body of an `if`) or `INCLUDE  foo` is "Invalid INCLUDE command",
  while the same line in a configuration file is accepted.
* **More than five fields in the OUT-BANDWIDTH column of the tcinterfaces
  file** (`rate:burst:latency:peak:minburst`) are an error. Shorewall 5.2.9
  meant to refuse them ("Invalid Out-BANDWIDTH"), but it splits the column
  into five variables, so the test for a `:` left in the last one never
  holds and the extra fields are ignored. This corrects that defect.
* **Event names** (IfEvent, SetEvent, ResetEvent, AutoBL) start with a
  letter or `_`. Shorewall 5.2.9 checks them with `[a-zA-z]` (a typo for
  `[a-zA-Z]`), which also lets `[`, `\`, `]`, `^`, `_` and a backquote
  start a name. This corrects that defect, keeping the leading `_`.
* **The Docker chain declarations in `--preview`.** Shorewall 5.2.9's
  preview writes the test of a DOCKER-ISOLATION-STAGE chain as
  `[ "$g_dockeisostage" ]` (a misspelled variable, without `-n`), the
  Docker chain declarations without indentation, and a command nested in
  a run-time block without its nesting; its script writers have them
  right. This corrects that defect: the preview shows what the script
  writes.
* **AutoBL's successive-interval message.** Shorewall 5.2.9 prints
  "Invalid successive interval () passed to AutoBL" without the value (a
  typo: `$succesive` for `$successive`). This corrects that defect.
* **`ipcalc`, `iprange` and `ipdecimal` refuse malformed input** (exit
  status 2, with a message naming the argument). Shorewall 5.2.9's
  `decodeaddr` and `encodeaddr` are shell arithmetic over any number of
  octets, in the shell's 64-bit integers, and `valid_address` does not
  count the octets, so `ipdecimal 1.2.3.4.5` prints 4328719365,
  `ipdecimal 4294967297` prints 0.0.0.1, `ipdecimal -1` prints
  255.255.255.255, `ipcalc 1.2.3/8` works on 0.1.2.3, `iprange
  1.2.3.4.5-1.2.3.4.9` on 2.3.4.5-2.3.4.9, and a malformed netmask in
  `ipcalc <address> <netmask>` is read as some VLSM. A calculator that
  answers a malformed question is worse than one that refuses it, so
  shorewallng accepts only: an address of exactly four octets, each one to
  three decimal digits of at most 255 (a three-digit octet starts with 1
  or 2, as in Shorewall; `08` is 8); a VLSM of decimal digits of at most
  32; a netmask that is such an address with contiguous one bits; an
  `ipdecimal` integer without a sign, in decimal, `0x` hexadecimal or
  leading-0 octal, of at most 4294967295; and an `iprange` range of two
  such addresses joined by one `-`, the first not above the second.
  Everything else is refused. A few messages differ from Shorewall's:
  "Missing VLSM" for `ipcalc <address>`, "Invalid VLSM: /<vlsm>" for every
  invalid VLSM, "Invalid IP address range" for a range without a `-`,
  "Missing IP address" for an empty address, and "Integer out of range (0
  to 4294967295)" for an integer outside that range.
  `ipcalc`'s `CIDR=` line shows the address and the VLSM in plain decimal
  (`ipcalc 08.0.0.1/024` shows `CIDR=8.0.0.1/24`); Shorewall's repeats
  them as written.

## Exit statuses

The CLI's exit statuses follow the GNU convention: 0 success, 1 failure, 2
usage error, 70 internal error. **They differ from Shorewall's**, which used
2 for most errors (also run-time failures) and 1 when no command was given.
A script that tests for a specific status may need a change; one that only
tests for success (0) does not. The README's "Exit statuses" section has
the table, and shorewallng(8) the statuses of each command under EXIT
STATUS.

Changed from Shorewall 5.2.9:

* Run-time failures exit 1, not 2: a command run by a user who is not root, a
  missing file or directory, a firewall that is not running, a failed
  `open`/`close`, `drop`/`logdrop`/`reject`/`logreject`/`allow` without a
  dynamic chain, a `restore` without the file, a `safe-*` that was not
  accepted, an invalid `shorewallng.conf` setting.
* Commands that run the generated script (`start`, `restart`, `reload`,
  `restore`, `enable`, `disable`, `reenable`, `savesets`) exit 1 when it
  fails, whatever status it returned. So do `stop`, `clear` and `reset`
  (Shorewall exited 0 whatever the script returned; `reset` when the
  firewall is not running or with a chain that does not exist exits 1).
* `call` without `$VARDIR/firewall` exits 1.
* `drop`, `logdrop`, `reject` and `logreject` exit 1 when a rule cannot be
  added, and `blacklist` when `ipset` cannot add the address (Shorewall
  exited 0). `iptrace`/`noiptrace` exit with the status of the first
  ip[6]tables run that fails (Shorewall: the last run).
* `try` and `safe-*` exit 1 when the compile or the generated script fails
  (Shorewall exits 0).
* A lock that cannot be taken within MUTEX_TIMEOUT exits 1 (Shorewall exited
  2 with procmail's `lockfile`, and otherwise went on without the lock). The
  generated script run directly (`$VARDIR/firewall enable eth0`) exits 2
  (Shorewall went on without the lock, or waited for ever with busybox
  `lock`).
* No command exits 2 (Shorewall: 1), and the usage text goes to standard
  error (Shorewall: standard output). `-c` with a directory that does not
  exist exits 1 before and after `compile`/`check`.
* The SysV init script exits 2 for an unknown command (Shorewall: 1).
* A usage error is found before the root check, so it exits 2 for every
  user (Shorewall checked for root first: `logwatch -30` as a normal user
  said "may only be run by root").

## Command-line changes

The command line is read by one parser with the usual rules: options may be
clustered (`-qx`), a value may be attached to its option or follow it, and
`--` alone ends the options. The forms below, which Shorewall accepted, do
not fit those rules. Each is now a usage error (exit status 2) whose message
names the new form.

| Old form | New form | Reason |
|----------|----------|--------|
| `-v0`, `-v1`, `-v2`, `-v-1`, also `-V0` and inside a cluster (`-qv2`) | `--verbosity=0` (or `--verbosity 0`), ... | `-v` only adds 1 to the verbosity; a value after it would read as more options |
| `-V` inside a cluster (`-qV`, `-VV`) | `-v` (`-qv`, `-vv`) | `-V` is `--version` |
| `nolock` as the first argument | `--nolock` or `-N` | A command word that is not a command |
| `co`, `ck` | `compile`, `check` | Abbreviations of the command names |
| A lone `-` ending the global options, or a command's options | `--`, or nothing | `-` alone is an argument |
| A `-` inside a cluster (`-q-x`, `show -x- ...`) | The letters, then `--` if needed | `-` is not an option letter |
| `-cq DIR` (Shorewall ignored the rest of the cluster after `-c`) | `-qc DIR` or `-q -c DIR` | The rest of the cluster is `-c`'s value |
| `logwatch -30` | `logwatch -- -30` | `-30` reads as the options `-3` and `-0` |
| The global `-t`, `-T`, `-D`, `-N`, `-x`, `-n`, `-f` or `-p` with `compile` or `check` | Leave it out | It has no effect on the compiler (the compiler takes no lock, runs no script and uses no pager) |

Newly accepted: an attached value (`-c/etc/fw`, `-c=/etc/fw`, `show -tnat`,
`safe-start -t10`), a long option's value as the next argument
(`--family 6`, `--rc FILE`), `-c DIR` after `compile` and `check`, and
`--log-file=PATH` (or `--log-file PATH`) for the commands that read the
packet log (`show log`, `dump`, `hits`, `logwatch`), which takes the place
of LOGFILE in `shorewallng.conf`: `shorewallng show --log-file=/var/log/ulogd.syslogemu log`.
Unknown options are reported as "invalid option".

**Service defaults.** The systemd units and init scripts pass OPTIONS,
STARTOPTIONS, RESTARTOPTIONS and RELOADOPTIONS from
`/etc/default/shorewallng[6]` (or the OpenWrt `OPTIONS`) to the CLI as they
are. A value such as `-v0` (Shorewall's Debian init script used it) or
`nolock` now stops the service with a usage error. Change it to the new
form (`--verbosity=0`, `--nolock`); the shipped files set none of these
options. The same applies to an init script you have modified.
