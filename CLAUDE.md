# CLAUDE.md

Notes for Claude Code sessions working in this repository. These are
standing instructions and orientation. The detail lives in the documents
listed under "Where to read more"; read those instead of guessing.

## What shorewallng is

A zone-based firewall for IPv4 and IPv6, written in Rust. It is one
binary, `shorewallng`, with `shorewallng6` as a symbolic link; the address family comes from
`-4`/`-6`/`--family` or from a program name that ends in `6`. It does two
jobs:

- **Compiler.** It reads a configuration directory
  (`zones`, `interfaces`, `policy`, `rules`, `snat`, `providers`, ...,
  `shorewallng.conf`) and writes a POSIX shell script. The script holds
  the ruleset, the runtime shell library and generated functions. The
  nftables back end (`src/backend/nftables/`) is the default
  (`BACKEND=nftables`, empty or not set); `BACKEND=iptables` selects
  `iptables-restore`/`ip6tables-restore` input instead. The nftables back
  end writes nft commands, and refuses with an error naming the line the
  features nftables cannot express ("does not support ...; set
  BACKEND=iptables") and a few rare options not written yet ("Not
  yet supported by the nftables back end"). IPTABLES, IP6TABLES, ARPTABLES
  and IPSET are ignored with it, with a warning (`backend::ignored_options`,
  `backend::used_setting`). Its scripts start/reload/restart/stop/clear in
  one transaction each, replacing every table of their family (never the
  other family's, nor inet, bridge or netdev tables); switching back ends
  is refused until `clear` (`src/cli/switch.rs`). `save` saves the table
  (`nft list table`) and `restore` loads it in one transaction; when nft
  refuses a load, the script names the configuration line of each refused
  rule (`#@` origin comments in the nft input). `show`, `dump`, `status`
  and `reset` work on its table without iptables (`src/cli/nft.rs`; nft's
  JSON read by our own parser, `src/backend/nftables/json.rs`). The
  dynamic commands change its table with nft (`src/cli/dynamic_nft.rs`;
  the rules they add are written by the back end's writer,
  `src/backend/nftables/command.rs`). `make test-packets` compares both
  back ends packet by packet. Its snapshots are in `tests/golden-nft/`;
  `make test-nft` checks that nft accepts its output (inside `unshare`);
  `SW_DUMP_LARGETEST_NFT` dumps its largetest output.
- **CLI.** `start`, `restart`, `reload`, `stop`, `clear`, `status`, `show`,
  `dump`, `drop`, `open`, `safe-restart` and the rest. The lifecycle commands
  compile in-process and then run the generated script. The reporting and
  dynamic commands call `iptables`, `ip`, `tc`, `ipset` and `conntrack`
  directly (`nft` in place of iptables and ipset with BACKEND=nftables).

The Rust code, its tests and the recorded snapshots are the source of truth.

## Architecture in one pass

```
argv -> cli::main -> cli/args.rs (lexopt) -> command dispatch
compile/check/lifecycle -> compiler::build_ruleset:
    Config (src/config/)          read shorewallng.conf, params, capabilities
 -> ZoneModel (src/zones.rs)      zones, interfaces, hosts
 -> RuleSet (src/ruleset.rs,      rules, actions/macros, policies, NAT, mangle,
             src/rules/,          accounting, providers, tc ...
             src/providers/, src/tc/)
 -> chain table (src/chains/)     typed rules (chains/matches.rs), optimizer,
                                  chains/emit.rs: the only writer of rule text
 -> Script (src/script/gen.rs)    shell script + share/runtime/{lib.common,
                                  lib.runtime,prog.footer} (built in with
                                  include_str!, not installed)
```

Key modules:

- `src/context.rs`: `Ctx`, the reading context every stage reads through.
- `src/config/reader.rs`: the file reader and preprocessor (`?IF`, `?SET`, ...).
- `src/config/optdesc.rs`, `conf.rs`, `values.rs`: the option table, the
  validation, and the value parsers. `migration.rs` holds `REMOVED_OPTIONS`
  and the other migration hints.
- `src/backend/`: the back ends' writers (`BACKEND=`): the iptables writer,
  and the nftables writer with its runtime library
  `share/runtime/lib.nftables`.
- `src/config/environment.rs`: which environment variables a compile reads,
  and the record of them in the AUTOMAKE header.
- `src/system.rs`: the `System` trait (`RealSystem`, the test double
  `FakeSystem`) and `XtablesWait`, the xtables-lock policy. All process,
  file, environment and stderr access goes through `System`.
- `src/diag.rs`: errors, and a single warning route; warnings print when
  they are raised.
- `src/cli/`: the CLI (lifecycle, show/report, dynamic commands, lock,
  `log.rs`, `syslog.rs`, `panic_hook.rs`).

## Where to read more

- `README.md`: user overview, quick start, upgrading.
- `docs/DEVELOPMENT.md`: the developer guide (layout, data flow, key
  abstractions, tests, "How to ...", conventions). Start here for any code
  change.
- `docs/TESTING.md`: the test tiers and what each one needs.
- `docs/MIGRATION.md`: moving an existing configuration of the program
  shorewallng is derived from to shorewallng.
- `docs/DIFFERENCES.md`: every deliberate difference from that program.
- `CHANGELOG.md`: the changes of each shorewallng version; the README's
  "Versioning" section (and `docs/DEVELOPMENT.md` section 8.1) says what
  a major, minor and patch version may change.
- `docs/man/*.xml`: DocBook man pages (`make man`).

## Build and test

Always go through the Makefile. It uses Ubuntu's versioned toolchain
(`CARGO ?= cargo-1.91`, `RUST_BIN=/usr/lib/rust-1.91/bin`). Never use or
refer to `~/.rustup`. Builds are offline; don't fetch crates or use the
network.

| Target | Purpose |
|---|---|
| `make build` / `make release` | Debug build / size-optimised release build. |
| `make test` | Unit, golden, CLI, address-tool, large, notice, doc and man cross-reference tests. Must pass. |
| `make clippy` | Lint all targets. Must stay at **0 warnings**. |
| `make golden` | Only `tests/golden.rs`. |
| `make golden-update` | Rewrite the golden snapshots (`tests/golden/`, `tests/golden-nft/`). Only for an intended change. Review every hunk of `git diff tests/golden tests/golden-nft` afterwards. |
| `make test-kernel` | Opt-in. `tests/kernel.rs` and `tests/lock.rs` start real firewalls inside `unshare -rn`/`-rnm` namespaces, and run the CLI's command sequences against their transcripts in `tests/golden-kernel/` (`SW_GOLDEN_UPDATE=1 make test-kernel` rewrites them; review the diff). |
| `make test-packets` | Opt-in. `tests/packets.rs` sends TCP, UDP and ICMP probes through a started firewall between network namespaces inside `unshare -rnm`, for the cases with a `topology`. |
| `make man` | Render `docs/man` to `target/man`. |
| `make deb` | Build the Debian package into `target/deb`. Never install it. |
| `make openwrt` | Build the OpenWrt package with the SDK in `../openwrt`. |
| `make openwrt-install` | Copy the `make openwrt` packages to the OpenWrt test router and install them there. Needs `OPENWRT_IP`. |
| `make openwrt-test` | Run the test suite in `../../nftestsuite` against the OpenWrt test router. |
| `make size` | Release build and binary size. |

After any change, run at least `make test` and `make clippy`. Packaging,
runtime-library or lifecycle changes also need `make test-kernel`,
`make deb` and `make openwrt`, as appropriate. No build step or test needs
`../old`.

### Test harness facts

- **Cases.** The samples and a case per feature area are in
  `tests/cases/<v4|v6>-<name>/` (`case.toml`, `config/`). Golden-only cases
  are in `tests/golden/extra/<name>/` (`case.toml`, `config/`, `expected/`).
  The golden snapshot lives in `tests/golden/` (the CLI snapshots in
  `tests/golden/cli/`), the nftables one in `tests/golden-nft/`, the kernel
  tests' transcripts in `tests/golden-kernel/`. The snapshots are the
  reference for shorewallng's behaviour.
- **`case.toml` keys** (read only by `tests/support/cases.rs`; no others
  are allowed): `family`, `capabilities`, `environment = "NAME=value"`
  (repeatable), and `topology = "<interface> <fw address>/<len> <host>...
  [default]"` (repeatable, one per firewall interface; the network of
  `make test-packets`).
- **Warnings** are not stored in snapshots. The `WARNINGS` table in
  `tests/golden.rs` asserts each expected warning.
- **Golden changes must be intended.** When a snapshot or transcript
  changes, list in your report which cases changed and why; reviewing that
  diff is the review of the behaviour change. An unexplained snapshot diff
  is a bug.
- **Back end of the test configs.** The main configuration file of every
  case (`tests/cases/*/config`, `tests/golden/extra/*/config`) ends with
  `BACKEND=iptables`, so the iptables snapshots test iptables. Tests compile
  a temporary copy (`Case::config_copy`, `cases::copy_config`);
  `Case::config_copy_nftables` replaces that line with `BACKEND=nftables`,
  and `ConfigCopy::use_default_backend` blanks it out. The case configs
  compile as they are (see `docs/DEVELOPMENT.md` section 3).
- **Hermetic tests.** Tests give the code a controlled environment
  (`test_environment`) and a stub `logger` from `cases::stub_bin()`. The stub
  writes only to `$SW_TEST_LOGGER_FILE`. No test may depend on the caller's
  environment or reach the real system log.
- **`tests/doc_refs.rs`** scans `src/`, `tests/`, `docs/`, `pkg/`, `share/`
  and the top-level files, including this one. Code, comments and docs
  describe the code as it is now. Never refer to planning documents, numbered
  work steps, finding ids, the work log, or how the code got to its current
  state. Module comments (`//!`) must not describe porting status, and every
  file in `src/` needs one. In every scanned file (this one too), the name
  of the program shorewallng is derived from, the language of its compiler
  and its last version number (`ORIGIN`), and that program's names for the
  chains and script names that shorewallng names after itself
  (`OLD_NAMES`), appear only in the notices of `tests/notices.txt`, on
  shorewall.org link lines (and the line before one), in the files of
  `ORIGIN_FILES` (the migration hints, `README.md`, `CHANGELOG.md`,
  `docs/MIGRATION.md`, `docs/DIFFERENCES.md`, the Debian changelog and
  copyright files, the notice list and its check), in the lines of
  `ORIGIN_LINES`, and in test input data (`origin_test_data`: the test
  cases' `config/` directories and the recorded capabilities files and nft
  listings). Describe shorewallng on its own terms everywhere else.
- **`tests/support/sequences.rs` `normalize_tc`** replaces the HTB
  `direct_packets_stat <n>` counter with `N`. The counter depends on stray
  packets in the namespace, which made the providers and traffic-shaping
  sequences flaky. Normalise other run-dependent values (counters, dates,
  versions) the same way rather than retrying.
- **`tests/notices.rs`** checks that every licence and attribution notice
  listed in `tests/notices.txt` (copyright lines, "Derived from" headers,
  licence lines, credits; `AUTHORS` names the holders) is still in its
  file, and that every notice is listed. Never remove a notice; when one
  moves, list it under its new file.
- Test env hooks: `SW_GOLDEN_UPDATE`, `SW_CASES`, `SW_LARGETEST_UPDATE`,
  `SW_DUMP_LARGETEST`, `SW_DUMP_LARGETEST_NFT`, `SW_SEQUENCE`. The test-only
  hooks in `docs/TESTING.md` must never be set in production.

### largetest (private)

`largetest/` is gitignored and private. It holds real-world
configurations, `largetest/shorewall` (and `largetest/shorewall6`), and
the reference that shorewallng wrote for them, `largetest/reference/`
(both families, both back ends, with and without helpers).
`tests/largetest.rs` compares the output with that reference as part of
`make test`, and skips a family whose configuration is absent.

- **Never** read, print, copy, quote, modify or describe the contents of
  `largetest/shorewall`, `largetest/shorewall6` or `largetest/reference`.
  Report only sizes, counts and whether files differ.
- After a change that is meant to change the output, and only after
  checking it with the dumps below and with the user's agreement, write
  the reference again: `SW_LARGETEST_UPDATE=1 make test CARGOFLAGS="--test
  largetest"`. The reference stays in `largetest/`.
- To check that a change leaves its output alone:
  ```sh
  SW_DUMP_LARGETEST=$PWD/target/golden-largetest/after-<tag> make test
  diff -rq target/golden-largetest/base target/golden-largetest/after-<tag>
  ```
- `target/golden-largetest/base` is the accepted baseline. If the diff is
  expected, re-baseline only after you have checked it, and only with the
  user's agreement: keep the old base under a new name, then copy `after-<tag>`
  to `base`. Use `diff | wc -l` and similar to describe a diff, never its
  lines.

## Standing rules

- **Configuration formats.** Never change a configuration file format
  (columns, the `-` placeholder, section syntax, option names or value
  syntax) without the user's explicit approval. Ask first.
- **Git.** No git writes (add, commit, rm, mv, stash, checkout of files)
  unless the user asks. Reading git is fine.
- **Host safety.** Never touch the host firewall, routing, tc, network
  interfaces or systemd. No sudo. Anything that affects the kernel runs only
  inside `unshare -rn`/`-rnm`. Don't install packages, the `.deb` or the
  binary on the host.
- **OpenWrt test router.** `make openwrt-install` and `make openwrt-test`
  act on a dedicated OpenWrt test router, not on this host, and may be run
  after `make openwrt` without asking. Its address, `OPENWRT_IP`, comes from
  the gitignored `local.mk` (template: `local.mk.example`) or the
  environment. Never write the address into a committed file, a report or
  an external request; if it is unset, ask the user to set it in `local.mk`.
- **Packaging never intentionally starts the firewall.** Our packaging
  scripts never start, restart or enable the service. Debian does neither
  (`pkg/deb/rules` passes `--no-enable --no-start --no-stop-on-upgrade`).
  On OpenWrt the packages have no install scripts of their own; OpenWrt's
  standard `default_postinst` enables and starts the init scripts (on an
  upgrade it only starts them), and we deliberately leave that alone: don't
  add scripts or init-script logic that fight it. The hotplug scripts start
  the firewall only when the service is enabled.
- **Read-only trees.** In the parent directory, `../old` (the source of the
  program shorewallng is derived from, a reading reference only: no build
  step or test uses it),
  `../openwrt` (the feeds) and the OpenWrt SDK are read-only references. In this repository, `pkg/openwrt` is the OpenWrt
  packaging you may edit.
- **Secrets.** Never read private keys or signing files (for example
  `private-key.pem`), wherever they are.
- **Privacy.** Never send the user's name, email or other personal details,
  or any largetest content, to an external service.
- **Removed options** (`REMOVED_OPTIONS` in `src/config/migration.rs`) are errors
  when compiling and warnings for the other commands. Unknown option names
  are errors and come with a "did you mean" hint.
- **Deliberate differences.** A deliberate semantic difference from the
  program shorewallng is derived from needs an entry in
  `docs/DIFFERENCES.md` (and
  `docs/MIGRATION.md` if users must act) and a reviewed change of the
  snapshots it affects.
- **Clippy** stays at 0 warnings. Don't silence lints with `allow` unless
  there's a stated reason.
- **Scratch files** go in the session scratchpad, not in the repository or
  `/tmp`.
- **Background processes.** Don't write `pgrep -f` wait loops, since they
  match their own shell and never end. Before finishing, check that you left
  no stray shells: `CP=$(ps -o ppid= -p $$); ps --ppid $CP`. Remove any
  temporary directories your runs left behind.

## Working style

- For large multi-step work, the user prefers one sub-agent per step or
  task, run in order. Each one verifies its work (`make test`,
  `make clippy`, and the largetest diff when compiler output could change),
  then reports. The coordinating session re-checks the results before moving
  on.
- Planning documents and the work log are kept **outside** the repository,
  in its parent directory (HTML planning documents and a Markdown log). Don't
  copy their identifiers into the repository (see `tests/doc_refs.rs`).
- **Remaining tasks and pending decisions** are collected in
  `remainingtasks.html`, kept outside the repository in its parent
  directory like the other planning documents: decisions (D-items) and
  confirmations that wait on the user, missed or incomplete work (W-items), known differences
  and deferred items. Read it before starting new work. Don't act on a
  decision or confirmation until the user has answered; when one is decided
  or a work item is done, record it there with the date instead of
  deleting it. The planning document outside the repository also has a
  section of open questions; the same rule applies.
- Toolchain, host-safety, privacy and largetest rules apply to sub-agents
  too. Repeat them in every sub-agent prompt.
