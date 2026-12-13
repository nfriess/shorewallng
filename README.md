# shorewallng

A Rust port of the Shorewall 5.2.9 firewall compiler, for IPv4 and IPv6, in one
binary. It reads a Shorewall-style configuration directory and writes the same
kind of shell script that the Perl compiler wrote (an `iptables-restore` /
`ip6tables-restore` ruleset plus the 5.2 shell runtime). The output stays
iptables-only.

Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors. Licensed under
GPL-2.0-or-later (see COPYING).

## Usage

    shorewallng [global-options] <command> [command-options] [arguments]
    shorewallng6 ...            (the same, IPv6 by default)

The man pages (`docs/man`, built with `make man`) describe the commands
(shorewallng(8); shorewallng6(8) is the same page), the options
(shorewallng.conf(5)) and each configuration file (shorewallng-<file>(5),
for example shorewallng-rules(5)); shorewallng-files(5) lists them all.

The command-line front end of Shorewall 5.2 (`shorewall help`) is being ported
in stages (docs/secondconversion.html, phases 10-13). Available now (phases
10-13):

| Command | What it does |
|---------|--------------|
| `compile` / `co` `[options] [[directory] output-file]` | Compile a configuration (below) |
| `check` / `ck` `[options] [-r\|--preview] [directory]` | Check a configuration; `-r` prints the ruleset |
| `version [-a]` | The version; `-a` also says how `$VARDIR/firewall` was compiled (root only) |
| `help` | The command summary |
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
| `safe-start`, `safe-restart`, `safe-reload` `[-t timeout] [directory]` | Start/restart/reload, then ask for confirmation (default 60 s); without a `y` the old configuration comes back (exit status 2) |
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
`.restart` or `.reload` and run that script with the same options and
environment as Shorewall's `run_it` (`$SHOREWALL_SHELL <script> -[ntpc]V
<VERBOSITY> -R <RESTOREFILE> <command>`, VARDIR exported, the configuration's
PATH); a script that has started the firewall copies itself to
`$VARDIR/firewall`, as in Shorewall. AUTOMAKE (Yes, a depth 1-99 or Recursive)
skips the compile when no file in the configuration directories is newer than
`$VARDIR/firewall`. They take the lock unless `-N` is given; STARTUP_ENABLED
must be Yes for start, restart and reload (exit status 6 otherwise).
`-p` (purge the conntrack table) needs the `conntrack` utility. The exit
statuses are the shell CLI's (see "Other changes" for the exceptions).

The reporting commands run the same system tools as Shorewall (iptables,
`ip`, `tc`, `ipset`, `conntrack`, `arptables`, `nfacct`, `iptaccount`, `ss`
or `netstat`, `lsmod`, ...), found in the configuration's PATH; a form whose
tool is missing says so and shows nothing else. As in Shorewall, they need
root except `show` ip, routing, saves, actions, action, macros, macro, vardir,
rc and config.
The log commands (`show log`, `dump`, `hits`, `logwatch`) read LOGFILE (default
`/var/log/messages`), the journal (`LOGFILE=systemd`, via `journalctl`), or
BusyBox's `logread` when syslogd runs with a circular buffer (`-C`).
Output goes through PAGER (or DEFAULT_PAGER) only when standard output is a
terminal and `-p` is not given, for the forms Shorewall pages (tables, chains,
log, connections, dump, ...).

The dynamic commands need root and take the lock (unless `-N`). drop,
logdrop, reject and logreject need a running firewall compiled with
DYNAMIC_BLACKLIST=Yes (or `ipset,...`, which also creates the chain);
blacklist needs the ipset form of DYNAMIC_BLACKLIST and honours its
`timeout=`, `log` (logger) and `disconnect`/`src-dst` (conntrack) options;
open and close need a running firewall with the `dynamic` chain; add and
delete need a running firewall and `ipset`. A missing `ipset` or `conntrack`
is a clear error ("The ipset utility cannot be located", "The 'disconnect'
option requires that the conntrack utility be installed"). As in Shorewall,
drop, logdrop, reject, logreject, allow and blacklist exit 0 even when a
rule could not be changed (the tool's message is shown), open/close exit 2
on failure, and iptrace/noiptrace exit with iptables' status.
`ipcalc`, `iprange` and `ipdecimal` are IPv4 only, as in Shorewall; they
produce the same output as the shell versions (tests/addr_golden.rs).

Global options come before the command, single-letter ones may be clustered
(`-vvT`): `-4`, `-6`, `--family=4|6`, `-q`, `-v` (`-v-1`, `-v0`, `-v1`, `-v2`
set the verbosity), `-t` (timestamps), `-T` (trace the generated script),
`-D` (debug iptables commands), `-N` (don't take the lock), `-x` (exact
counters), `-n` (no routing changes), `-f` (fast restore), `-p` (no pager),
`-c <directory>` (configuration directory), `--rc=FILE` and
`--share-dir=DIR`. `-h`/`--help` and `-V`/`--version` are kept from the
first version (in Shorewall, `-V` was another spelling of `-v`).

`compile` and `check` options: `-4`/`-6`/`--family=4|6`, `-d`/`--directory=DIR`,
`-v`/`--verbose`, `-q`/`--quiet`, `-t`/`--timestamp`, `-l`/`--log=FILE`,
`--log-verbosity=N`, `--config-path=PATH`, `--test` (deterministic output, no
timestamps or versions), `--rc=FILE`, `--share-dir=DIR`, `--capabilities=FILE`,
and (check) `-r`/`--preview`. They may also be given before the command.
Without an output file, `compile` writes `$VARDIR/firewall`, as Shorewall's
`compile` does; `check` only verifies the configuration.

Without a capabilities file (in the configuration directory or given with
`--capabilities`), the compiler probes the running kernel with the same
iptables commands as Shorewall 5.2. Probing needs root (it creates and removes
two scratch chains named `fooX<pid>`); otherwise supply a capabilities file.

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
| Start-up log (STARTUP_LOG) | /var/log/shorewallng-init.log | /var/log/shorewallng6-init.log |

With the cargo feature `openwrt` the state directories are
`/lib/shorewallng` and `/lib/shorewallng6`. No shorewallrc file is installed
or read by default; `--rc FILE` (a file in shorewallrc syntax: `CONFDIR`,
`SHAREDIR`, `VARLIB` or `VARDIR`, `DEFAULT_PAGER`) overrides these paths. A
`vardir` file in the configuration directory (`VARDIR=/tmp/state/shorewallng`,
as the OpenWrt package installs) moves the state directory; as in Shorewall,
it wins over VARLIB or VARDIR in an `--rc` file (it may refer to them as
`$VARLIB`/`$VARDIR`). The lifecycle commands create VARDIR if it is missing.

The CLI and the generated script share a lock, `$VARDIR/lock` (LOCKFILE,
MUTEX_TIMEOUT), with the same protocol as Shorewall 5.2's lib.common: a PID
file, or flock(2) where `lock` in PATH is a busybox symbolic link (OpenWrt).

## Migrating from Shorewall

Configurations in `/etc/shorewall` and `/etc/shorewall6` are not read. Copy
them to `/etc/shorewallng` and `/etc/shorewallng6` and rename
`shorewall.conf` to `shorewallng.conf` and `shorewall6.conf` to
`shorewallng6.conf`. If your configuration still uses legacy files or options
(below), convert it with Shorewall 5.2 (`shorewall update`) first.

## Differences from Shorewall 5.2 and dropped features

Each dropped feature stops the compile with an error that names the feature.

| Feature | New behaviour | What to do instead |
|---------|---------------|--------------------|
| Embedded Perl (`?BEGIN PERL`, `?PERL`, the Perl `compile` and `initdone` user exits) | Error: embedded Perl is no longer supported | Use shell (`?BEGIN SHELL`), or rewrite as plain configuration. Preprocessor expressions are limited to the grammar below. |
| `--update` and all conversions | Error | Convert with Shorewall 5.2 first |
| Legacy files `masq`, `tcrules`, `blacklist`, `routestopped`, `notrack`, `tos` | Error if present | Convert with Shorewall 5.2 first (`snat`, `mangle`, `blrules`, `stoppedrules`, `conntrack`) |
| Eliminated options `LOGRATE`, `LOGBURST`, `EXPORTPARAMS`, `LEGACY_FASTSTART`, `IPSECFILE`, `WIDE_TC_MARKS`, `HIGH_ROUTE_MARKS`, `BLACKLISTNEWONLY`, `CHAIN_SCRIPTS`, `MODULE_SUFFIX`, `MAPOLDACTIONS`, `INLINE_MATCHES`, `LOAD_HELPERS_ONLY` | Error naming the option | Remove the option |
| Deprecated option `LEGACY_RESTART` | Error | Remove the option |
| Renamed-option aliases | Error naming the new option | Use the new name |
| ULOG logging | Error | Use NFLOG |
| `RFC1918_LOG_LEVEL` / `norfc1918` | Error | Use `rfc1918` handling in the interface or blrules |
| Old-kernel / old-iptables workarounds (`OLD_CONNTRACK_MATCH`, `OLD_IPSET_MATCH`, `OLD_HL_MATCH`, `OLD_IPP2P_MATCH`, non-KLUDGEFREE paths, pre-3.x kernel branches) | Capabilities ignored; only the modern syntax is emitted | Nothing |
| `deprecated/` directory in `CONFIG_PATH` | Removed | Nothing |
| Compiling for export (`-e`/`--export`, Shorewall-lite), the `export` command, `-e` as a global option | Error: export is not supported in shorewallng (exit status 2 for the CLI forms) | Install shorewallng on the target system and compile there |
| `remote-start`, `remote-restart`, `remote-reload`, `remote-getrc`, `remote-getcaps` | Error: "not supported in shorewallng; run shorewallng on the target system" (exit status 2) | Run shorewallng on the target system |
| `-l` (Shorewall Lite) as a global option | Not a global option; before `compile`/`check` it is the compiler's `-l FILE` (log) | Nothing |
| A shorewallrc file | Not installed or read by default (plan S6) | `--rc FILE` if the paths must change |

### Preprocessor expressions

`?IF`, `?ELSIF` and `?SET` expressions are evaluated by a small built-in
parser (no Perl). It supports literals, `$var`, `__CAPABILITY`, `__IPV4`,
`__IPV6`, `@n`, `!`, `&&`, `||`, `and`, `or`, `not`, numeric and string
comparisons, `=~` and `!~` (regex-lite syntax) and parentheses, with Perl-style
truthiness. Anything else is an error that names the expression.

### Other changes

* The nine shipped actions that used embedded Perl (Broadcast, Multicast,
  DropSmurfs, Limit, AutoBL, forwardUPnP, IfEvent, SetEvent, ResetEvent) are
  built in; their action files use `?BUILTIN <name>`.
* Error and warning messages are new. They always carry file and line.
* The shipped data lives in one merged tree (`share/`): per-family differences
  use `?if __IPV4` / `?if __IPV6`, and IPv6-only macros are in `share/ipv6/Macros`.
* The runtime library's default MODULESDIR also searches `/lib/modules/$(uname -r)`
  itself (as OpenWrt's Shorewall package patches it), on every platform. This is
  the only line in which generated scripts differ from Shorewall 5.2.9's
  (share/runtime/CHANGES).
* CLI messages are new; exit statuses follow the shell CLI (2 for errors, 6
  when STARTUP_ENABLED=No stops a start, 1 for usage). As in the shell,
  `stop`, `clear` and `reset` exit 0 whatever the script returns, and `try`
  exits 0. Exception: when the compiler fails, `try` and `safe-*` exit with the
  compiler's status (the shell exits 0 there because of an `if ! ...; then
  status=$?` slip).
* `call <function>` always calls a function of the generated script (Shorewall
  first looked for a function of its own CLI libraries).
* `-N` works as documented (Shorewall 5.2.9's option loop never consumes the
  `N`, so `shorewall -N <command>` loops forever; the legacy first argument
  `nolock` still works in both).
* safe-* read the answer themselves, with the timeout in seconds or with an
  `s`, `m` or `h` suffix (with dash as /bin/sh, Shorewall hands the read to
  bash, which rejects a suffixed timeout at once and accepts only a lower-case
  `y`).
* `start -f` and `restart -f` follow Shorewall 5.2's standard CLI: `-f`
  means "reuse `$VARDIR/firewall` if it is up to date" (start) or "run
  `$VARDIR/firewall` without compiling" (restart/reload). The fast restore
  from RESTOREFILE belonged to Shorewall-lite and is not provided. `ipcalc` and `ipdecimal`
  read octets and VLSMs as decimal (the shell's arithmetic reads `08` as bad
  octal), and `ipdecimal` rejects arguments that are not numbers.

### Intentional differences from Shorewall 5.2.9

These are deliberate fixes where the Perl compiler or the shell CLI is wrong,
or where its behaviour depends on chance.

* **IPv6 rtrules with an `interface:network` SOURCE** (for example
  `eth2:[2001:db8::]/64`, `eth2:[2001:db8::1]` or `eth2:<2001:db8::/64>`).
  Shorewall6 5.2.9 writes the raw column into the rule (`ip -6 rule add
  eth2:[2001:db8::]/64 ...`), which fails when the firewall starts.
  shorewallng writes `ip -6 rule add iif eth2 from 2001:db8::/64 ...`, as
  Shorewall does for IPv4, with the interface's physical name. The matching
  delete and stop (undo) commands use the same form.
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
  the IPv6 pattern; `show ipsec` exits 0 (5.2.9 exits 1 when the SAD is
  empty, the status of its final `egrep -v`); `dump extra` exits 2 like other
  usage errors (5.2.9 exits 0, the dumpfilter's status); IPv6 `show
  connections` without `conntrack` shows the kernel's table (5.2.9 tests a
  file that does not exist and prints nothing); `show event` without a name is
  "Missing argument"; only the log commands require a readable LOGFILE (5.2.9
  requires it for every `show` run as root).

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

## Building and installing

The Makefile uses Ubuntu 24.04's versioned Rust toolchain (packages
`rustc-1.91` and `cargo-1.91`; `rust-1.91-clippy` for `make clippy`).
Use `make CARGO=cargo` to build with another toolchain (MSRV 1.85).

    make build      # cargo build
    make test       # unit and semantic tests (no Perl needed); also compares
                    # largetest/shorewall with largetest/perl* when present,
                    # and ipcalc/iprange/ipdecimal with the Shorewall 5.2.9
                    # shell functions in ../old/shorewall when present
    make perl-ref   # regenerate tests/cases/*/perl from the Perl compiler
    make test-kernel  # opt-in: compile, start and stop sample firewalls (and a
                      # providers + traffic-shaping configuration), probe
                      # capabilities with `show capabilities`, and check that
                      # the CLI's lock and lib.common's mutex_on exclude each
                      # other, all inside an unprivileged user+network+mount
                      # namespace (unshare -rnm)
    make test-cli   # opt-in: stage a sandbox install of the original
                    # Shorewall 5.2.9 (shell CLI and Perl compiler) from
                    # ../old/shorewall (read only), run the same lifecycle
                    # command sequences (lifecycle, try/safe-*, reporting and
                    # dynamic commands) with both CLIs, each in its own
                    # unshare -rnm namespace, and compare exit statuses,
                    # kernel state, VARDIR files and (reporting, dynamic)
                    # normalised output. CLI_SIDE_SEQ=<sequence> runs one
                    # sequence; each step is killed after
                    # CLI_SIDE_STEP_TIMEOUT s (60), each case after
                    # CLI_SIDE_CASE_TIMEOUT s (1800)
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

### Installing

`make install` builds the release binary and installs it. It honours DESTDIR
(staging, no root needed), PREFIX, SBINDIR, SHAREDIR and CONFDIR.
`/etc/shorewallng[6]` get the default (empty) templates, mode 0700/0600, only
if they do not exist yet. These parts are optional; each is skipped when its
variable is empty, which is the default:

| Variable | Example | Installs |
|----------|---------|----------|
| MANDIR | /usr/share/man | the man pages into MANDIR/man5 and man8. They are rendered first (`make man`) when target/man is missing or older than docs/man or Cargo.toml. |
| SERVICEDIR | /usr/lib/systemd/system | shorewallng.service and shorewallng6.service (pkg/) |
| INITDIR | /etc/init.d | the SysV init scripts shorewallng and shorewallng6, both from pkg/init.sh |
| SYSCONFDIR | /etc/default | the defaults files shorewallng and shorewallng6 (pkg/default: OPTIONS, STARTOPTIONS, RESTARTOPTIONS, RELOADOPTIONS, STOPOPTIONS), only if they do not exist yet |
| LOGROTATEDIR | /etc/logrotate.d | pkg/logrotate as shorewallng (the STARTUP_LOG files) |

The units and init scripts are written with SBINDIR and the defaults
directory (SYSCONFDIR, or /etc/default) substituted. A Debian-style install:

    make install MANDIR=/usr/share/man SERVICEDIR=/usr/lib/systemd/system \
        INITDIR=/etc/init.d SYSCONFDIR=/etc/default LOGROTATEDIR=/etc/logrotate.d

`make install` never enables or starts anything. Configure the firewall,
set `STARTUP_ENABLED=Yes` in shorewallng.conf, check it with
`shorewallng check`, and then enable the service
(`systemctl enable --now shorewallng`).

`make uninstall` with the same variables removes the binary, the symbolic
link, the shared tree, the man pages, units, init scripts and logrotate file.
It keeps the configuration directories, the defaults files and
/var/lib/shorewallng[6]. Stop and disable the services first.

The systemd units follow Shorewall 5.2.9's: `Type=oneshot`,
`RemainAfterExit=yes`, `EnvironmentFile=-/etc/default/shorewallng[6]`, started
after network-online.target (shorewallng6 also after shorewallng), and
conflicting with iptables.service/ip6tables.service and firewalld.service.
`systemctl stop` runs `shorewallng stop` (the stopped state, from
stoppedrules), not `clear`. They are wanted by multi-user.target (Shorewall
used basic.target). The init script reads the same defaults file and, on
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
| shorewallng (arch) | /usr/sbin/shorewallng, /usr/share/shorewallng, /etc/shorewallng, /etc/default/shorewallng, /etc/init.d/shorewallng, /etc/logrotate.d/shorewallng, shorewallng.service, all the man pages except the shorewallng6(8) link, README.md, README.Debian and the IPv4 samples in /usr/share/doc/shorewallng/examples. Depends on iptables and iproute2; recommends ipset and conntrack; suggests arptables and ebtables. |
| shorewallng6 (all) | the /usr/sbin/shorewallng6 and shorewallng6(8) links, /etc/shorewallng6, /etc/default/shorewallng6, /etc/init.d/shorewallng6, shorewallng6.service and the IPv6 samples. Depends on shorewallng of the same version. |

The services are installed but neither enabled nor started
(`dh_installsystemd --no-enable --no-start`, `dh_installinit --no-enable
--no-start`), so a sample or empty configuration cannot lock you out;
README.Debian explains how to configure and enable them. Removing the
package does not stop the firewall; purging removes /var/lib/shorewallng[6]
and the start-up logs. shorewallng does not conflict with the shorewall
packages (different names and paths), but do not run both at once.

### OpenWrt packages

The OpenWrt package is in `../openwrt/package/shorewallng/` (an OpenWrt SDK
next to this repository; it will later move to `pkg/openwrt/`). One Makefile
builds two packages from this source tree with `USE_SOURCE_DIR`, using the
SDK's own Rust toolchain and the cargo feature `openwrt`:

    make openwrt    # make -C ../openwrt package/shorewallng/compile

The `.apk` files are written to the SDK's `bin/packages/<arch>/base/`.
OpenWrt 25.12 uses apk v3 packages, which are not tar files: list one with
`staging_dir/host/bin/apk adbdump FILE` in the SDK.

| Package | Contents |
|---------|----------|
| shorewallng | /usr/sbin/shorewallng; /usr/share/shorewallng (the share tree without Samples, plus wait4ifup); /etc/shorewallng (templates, `vardir`); /etc/init.d/shorewallng (procd, START=50); /etc/hotplug.d/iface/05-shorewallng. Depends on ip, iptables, kmod-ipt-conntrack, kmod-ipt-nat, kmod-ipt-hashlimit, kmod-ipt-raw and iptables-mod-hashlimit. |
| shorewallng6 | the /usr/sbin/shorewallng6 link; /etc/shorewallng6; /etc/init.d/shorewallng6; /etc/hotplug.d/iface/05-shorewallng6. Depends on shorewallng, IPv6 support, ip6tables, kmod-ipt-raw6 and kmod-ipt-nat6. |

Differences from the feed's shorewall/shorewall6 packages:

* No Perl, no shorewall-core package, no `shorewallrc` and no `hostname`
  helper. No man pages or other documentation, to save space.
* `/etc/shorewallng[6]` are conffiles. Their `shorewallng[6].conf` has the
  feed's changes: `LOG_LEVEL="warn"`, `SUBSYSLOCK=/var/lock/shorewallng[6]`
  and `PATH="/usr/sbin:/usr/bin:/sbin:/bin"`. They are applied at package
  time by `files/openwrt-conf.sed`, not as patches.
* VARDIR is on tmpfs and separate per family: the `vardir` files set
  `/tmp/state/shorewallng` and `/tmp/state/shorewallng6`. (Without them the
  `openwrt` build would use `/lib/shorewallng[6]`.)
* The hotplug scripts run `shorewallng[6] start` when `lan` comes up and
  `shorewallng[6] enable|disable "$DEVICE"` for `wan*` interfaces.
* The init scripts accept OPTIONS, STARTOPTIONS, STOPOPTIONS and
  RESTARTOPTIONS like the feed's.

The templates have `STARTUP_ENABLED=No`, so configure the firewall, check
it with `shorewallng check`, and then set `STARTUP_ENABLED=Yes`. VARDIR is
on tmpfs, so the first start after each boot compiles. Without a
`capabilities` file, that compile also probes the kernel. To make boot
faster, write one with `shorewallng show -f capabilities >
/etc/shorewallng/capabilities` (and the same with `shorewallng6` for IPv6),
and regenerate it after kernel or iptables upgrades.

The Makefile refers only to its `files/` directory and `USE_SOURCE_DIR`,
which defaults to a path relative to the Makefile's real location: `../..`
when it is in `pkg/openwrt`, otherwise `../../../shorewallng`. To move the
package into this repository, copy it to `pkg/openwrt/` and replace
`package/shorewallng` in the SDK with a symbolic link to it, for example
`ln -s ../../shorewallng/pkg/openwrt package/shorewallng`. Override the
source with `make package/shorewallng/compile USE_SOURCE_DIR=/path`.
