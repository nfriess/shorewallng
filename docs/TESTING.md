# Testing shorewallng

This guide describes the tests: what each tier checks, how to run it, and
how to add a case. [DEVELOPMENT.md](DEVELOPMENT.md) describes the code, and
its section 9 the harnesses in more detail.

Build and test through the Makefile. It uses Ubuntu 24.04's versioned
toolchain (`cargo-1.91`); `make CARGO=cargo` uses another one.

## The tiers

| Tier | Files | Run with | Needs |
|------|-------|----------|-------|
| Unit tests | `#[cfg(test)]` modules in `src/` (and `src/cli/*_tests.rs`, `src/config/environment_tests.rs`, `src/chains/optimize_level8_tests.rs`) | `make test` | nothing |
| Golden snapshot | `tests/golden.rs`, `tests/golden/` | `make test`, or `make golden` alone | `sh`; `bash` and `busybox` if installed |
| Semantic (against Perl) | `tests/semantic.rs`, `tests/cases/*/perl/` | `make test` | nothing (the references are committed) |
| CLI | `tests/cli.rs` | `make test` | `unshare -rn` for some checks (skipped with a note otherwise) |
| Man cross-reference and documentation | `tests/man_xref.rs`, `tests/doc_refs.rs` | `make test` | nothing |
| Address tools | `tests/addr_golden.rs`: `ipcalc`, `iprange` and `ipdecimal` against the original shell functions | `make test` | `../old/shorewall` (skipped otherwise) |
| Canonicalizer | `tests/canon_unit.rs`: the ruleset comparison used by the semantic tests | `make test` | nothing |
| Large test | `tests/largetest.rs` | `make test` | a private configuration in `largetest/` (skipped when absent) |
| Kernel | `tests/kernel.rs`, `tests/lock.rs` (`#[ignore]`d) | `make test-kernel` | `unshare -rnm`, iptables; some checks iptables-legacy and flock |
| Side by side | `tests/cli_side.rs` (`#[ignore]`d) | `make test-cli` | `unshare -rnm`, the original Shorewall 5.2.9 source in `../old/shorewall` (read only), Perl |

`make clippy` must also pass with no warnings, and `make man` renders the
man pages (any message from xmllint or xsltproc fails it).

None of the tests needs root, and none touches the host's firewall,
routing, traffic shaping or system log: everything that changes kernel
state runs inside an unprivileged user and network namespace.

### Unit tests

Single functions, next to the code. Many load a case configuration with
`compiler::tests_support::case_ctx("v4-...")` and a `FakeSystem` (the test
double of the `System` trait: processes, files, the environment, time), so
they run no external program. `config/environment_tests.rs` compiles
copies of `v4-two-interfaces` with a given environment (where variables
come from, the AUTOMAKE record, shell code).

### Golden snapshot

The exact output, byte for byte, of every case: the preview (`check -r`),
the script (`compile`) or the error message, plus the CLI's help and
version texts and a table of exit statuses (`tests/golden/cli/`). Every
generated script also passes `sh -n`, `bash -n` and `busybox ash -n`.
Warnings are not stored; `WARNINGS` in `tests/golden.rs` lists the
warnings each case must show.

The test never rewrites the snapshot by itself. After a change that is
meant to change the output, run `make golden-update` and review every hunk
of `git diff tests/golden` before committing it. Any other change must pass
`make golden` unchanged.

### Semantic tests

Each case in `tests/cases/<case>/` is compiled and compared with the
committed output of Shorewall 5.2.9's Perl compiler in `perl/`. Rulesets
are compared structurally (`tests/support/canon.rs`) and shell functions
after normalization (`tests/support/script_cmp.rs`). Where shorewallng
differs on purpose, the case's `case.toml` says so (see "Adding a case").
`make perl-ref` regenerates the references; it needs Perl and the original
source tree in `../old/shorewall`.

### CLI tests

`tests/cli.rs` runs the real binary as a user would: finding its shared
files, exit statuses, usage texts, removed and unknown options, the init
script, the system-log path of `start`. The checks that start a firewall
run in `unshare -rn`.

### Man cross-reference and documentation

`tests/man_xref.rs`: every option and command in the man pages exists in
the code and the other way round, and every command has a row in the
EXIT STATUS table of shorewallng(8). `tests/doc_refs.rs`: no source, test,
documentation, packaging or build file refers to documents that are not
in the repository, and every module in `src/` has a `//!` comment that
describes it.

### Large test

`tests/largetest.rs` compiles a private real-world configuration kept in
`largetest/` (git-ignored) and compares it with its Perl reference. It
copies the configuration into `target/`, applies the migration of
[MIGRATION.md](MIGRATION.md) to the copy (removed options dropped,
`shorewall.conf` renamed, CONFIG_PATH pointed at shorewallng's
directories) and deletes the copy afterwards; `largetest/` itself is never
changed. Without `largetest/` it passes with a note.

`SW_DUMP_LARGETEST=DIR make test` writes the preview, the script and the
warnings of each run to `DIR` (and `DIR/helpers`), so that two versions can
be compared with `diff -r`.

### Kernel tests

`make test-kernel` compiles, starts and stops sample firewalls (and a
providers and traffic-shaping configuration) inside `unshare -rnm`, reads
rule comments and log prefixes back with `iptables-save`, sends loopback
traffic through a loopback zone, probes the capabilities, and checks that
the CLI's lock and the runtime library's `mutex_on` exclude each other.
A test whose tools are not usable in the namespace skips with a note.

### Side-by-side tests

`make test-cli` stages a sandbox install of the original Shorewall 5.2.9
(shell CLI and Perl compiler) from `../old/shorewall`, runs the same
command sequences (lifecycle, `try`/`safe-*`, reporting and dynamic
commands) with both CLIs, each in its own `unshare -rnm` namespace, and
compares the exit statuses, the kernel state, the VARDIR files and the
normalized output. Known, deliberate differences are listed in the test.

## Variables of the test harnesses

| Variable | Used by | Effect |
|----------|---------|--------|
| `SW_CASES=a,b` | golden, semantic | Run only these cases |
| `SW_GOLDEN_UPDATE=1` | golden (`make golden-update`) | Rewrite the snapshot instead of comparing |
| `SW_DUMP_PREVIEW=DIR`, `SW_DUMP_SCRIPT=DIR` | semantic | Write each case's preview or script to `DIR` |
| `SW_DUMP_LARGETEST=DIR` | largetest | Write the outputs to `DIR` |
| `CLI_SIDE_SEQ=<sequence>` | side by side | Run one command sequence |
| `CLI_SIDE_STEP_TIMEOUT`, `CLI_SIDE_CASE_TIMEOUT` | side by side | Seconds before a step (default 60) or a case (default 1800) is killed |

**A controlled environment.** shorewallng reads the process environment
(variables can be used in the configuration), so the harnesses give the
code they test a fixed one: PATH, plus the variables a golden case lists in
its `case.toml` (`environment = "NAME=value"`). No result depends on the
environment of whoever runs the tests; `env WAN_HAS_IP=1 make golden`
changes nothing. PATH starts with `target/test-bin`, whose `logger` stands
in for logger(1): it writes its arguments to the file named by
`SW_TEST_LOGGER_FILE`, if set, and never to the system log. The kernel
tests run with the caller's environment.

**Copies of the configurations.** The case configurations in
`tests/cases` are the inputs of the Perl references, and some still set
options that shorewallng has removed. Every test that compiles one uses a
copy under `target/test-configs/` with those lines blanked (so line
numbers stay the same), deleted when the test ends.

## Adding a case

* **A configuration with a Perl reference:** create
  `tests/cases/<v4|v6>-<name>/` with `case.toml` (`family`,
  `capabilities` naming a fixture in `tests/fixtures/capabilities/`,
  `expect = "preview"` or `"script"`) and `config/`. Run `make perl-ref`
  for the reference, then `make golden-update` for its snapshot, and review
  both.
* **Behaviour with no Perl reference** (a fix, a feature of shorewallng's
  own, an error message): add `tests/golden/extra/<name>/` with
  `case.toml` and `config/`, run `make golden-update` and review the new
  files under `expected/`. Add a row to `WARNINGS` in `tests/golden.rs`
  when the case is about a warning.
* **A deliberate difference from Perl:** in the case's `case.toml`,
  `accepted` skips whole chains, `accepted_rule = 'TABLE:CHAIN REFERENCE
  RULE ==> NEW RULE'` replaces one rule of the reference, and
  `accepted_command = 'REFERENCE LINE ==> NEW LINE'` one script command;
  give the reason in a comment. An entry that matches nothing fails the
  case. A change to the shared runtime (`share/runtime/`) is accepted once,
  in `tests/support/script_cmp.rs`.
* **A command line:** add it to `tests/fixtures/cli/corpus.txt`; CLI
  behaviour that needs a running firewall belongs in `tests/cli.rs` (in a
  namespace) or in the unit tests with `FakeSystem`.
* **A unit test** asserting on the preview text: see the tests in
  `src/compiler.rs` and `compiler::tests_support`.

## Test hooks in the shipped binary

Three environment variables change the behaviour of the shipped binary so
that the tests can drive interactive and timed commands. They are read
only from the environment and have no command-line or configuration
equivalent.

| Variable | Effect |
|----------|--------|
| `SHOREWALLNG_TEST_ANSWER` | Answers the confirmation of `safe-start`, `safe-restart` and `safe-reload` instead of standard input: `y` or `Y` accepts the new configuration, anything else rejects it, at once. |
| `SHOREWALLNG_TEST_CLOCK=instant` | Makes waits end at once: the timeout of `try`, the confirmation of `safe-*` when no answer is set (which then counts as not confirmed), and the pauses of `logwatch`. |
| `SHOREWALLNG_TEST_ITERATIONS=N` | Stops `logwatch` after N screens. |

**Never set these on a production system**, for example in root's
profile, `/etc/default/shorewallng` or a service's environment. With
`SHOREWALLNG_TEST_ANSWER=y`, `safe-restart` keeps a new configuration
without asking, even one that has cut you off, which defeats its purpose;
with `SHOREWALLNG_TEST_CLOCK=instant`, `try` with a timeout goes back at
once and every `safe-*` command undoes its change.
