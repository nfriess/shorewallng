// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Capability probing (Perl: Config.pm::determine_capabilities and the
//! `%detect_capability` functions).
//!
//! [`determine_capabilities`] runs both probes, whatever back end the
//! configuration selects: first the nftables probe ([`super::nftprobe`]),
//! which also answers the conntrack helpers when nft is usable, then the
//! iptables probe for what is still unknown. Without an iptables program,
//! `IPTABLES_AVAILABLE` is None and the iptables capabilities are empty; the
//! ones probed with tc or ip alone ([`CapGroup::Tool`]) are still probed.
//! With BACKEND=nftables ([`ProbeEnv::iptables_optional`]) an iptables
//! program that does not work counts as none: one that fails the first
//! commands of the probe (it cannot create the scratch chains with a state
//! match, for example a link to a busybox without that applet). With
//! BACKEND=iptables that is an error.
//!
//! The iptables probes are the same iptables commands that Perl runs, against two
//! scratch chains (`fooX<pid>`, `foo1X<pid>`, and `fooX<pid>` in the other
//! tables a probe needs), a scratch ipset and a scratch nfacct object, all
//! removed afterwards. Without a capabilities file every capability is
//! detected up front ([`determine_capabilities`]), which gives the same
//! results as Perl's lazy detection. A capability that a capabilities file
//! does not list is probed when it is first needed ([`LazyProbe`], kept by
//! [`Capabilities`]). Kernel modules are not loaded (Perl's
//! LOAD_HELPERS_ONLY / MODULESDIR handling is not ported): the probes rely
//! on module autoloading.
//!
//! * Commands run as argument vectors through [`System::run`], never through
//!   a shell, so an `IPTABLES` path with spaces or shell characters works.
//! * iptables commands follow the xtables-lock policy of [`XtablesWait`]:
//!   with `-w SECONDS` when iptables accepts it (detected once per probe),
//!   otherwise polled. A command that still cannot get the lock ends the
//!   probe with an error; the capability is never recorded as absent.
//! * While scratch objects may exist, SIGINT, SIGTERM and SIGHUP are blocked
//!   ([`SignalBlock`]). A signal that arrives stops the probe after the
//!   running command; the objects are removed (with the same lock policy),
//!   and unblocking the signal then delivers it. The panic hook removes them
//!   too ([`remove_scratch_objects_before_exit`]), with the same cleanup
//!   ([`Scratch::remove`]).

use super::capabilities::{Cap, CapGroup, Capabilities};
use crate::diag::{Error, ErrorKind, Result};
use crate::family::Family;
use crate::system::{xtables_lock_conflict, CmdOutput, System, XtablesWait};
use std::rc::Rc;
use std::sync::Mutex;

/// Capability version written by this compiler (Perl: `$globals{CAPVERSION}`).
pub const CAPVERSION: &str = "50207";

/// Inputs of the probes taken from the configuration.
pub struct ProbeEnv<'a> {
    pub family: Family,
    /// iptables/ip6tables program; empty when there is none.
    pub iptables: String,
    /// nft program; empty when there is none.
    pub nft: String,
    pub ipset: String,
    pub tc: String,
    pub ip: String,
    pub arptables: String,
    /// How long iptables commands wait for the xtables lock.
    pub lock_wait: XtablesWait,
    /// An iptables program that does not work is taken as missing
    /// (BACKEND=nftables), rather than an error.
    pub iptables_optional: bool,
    pub sys: &'a dyn System,
}

/// Why the iptables probe could not start.
enum StartFailure {
    /// iptables does not work: it could not create the scratch chains with
    /// a state match. The capabilities as they were before the probe.
    NotWorking(Box<Capabilities>, Error),
    /// The xtables lock or a signal stopped the probe.
    Stopped(Error),
}

impl From<StartFailure> for Error {
    fn from(f: StartFailure) -> Error {
        match f {
            StartFailure::NotWorking(_, e) | StartFailure::Stopped(e) => e,
        }
    }
}

/// The capabilities that are set rather than probed, or always absent:
/// never probed on their own.
// Perl: determine_capabilities sets the first four; the others have no
// detection function in 5.2.9 (always false)
const NOT_PROBED: [Cap; 9] = [
    Cap::Capversion,
    Cap::Kernelversion,
    Cap::LogOptions,
    Cap::WaitOption,
    Cap::OldConntrackMatch,
    Cap::OldIpp2pMatch,
    Cap::OldHlMatch,
    Cap::OldIpsetMatch,
    Cap::UlogTarget,
];

/// Can the capability be probed on its own with iptables (for a
/// capabilities file that does not list it)?
pub(crate) fn is_probed(cap: Cap) -> bool {
    !NOT_PROBED.contains(&cap) && !cap.is_availability() && cap.group() != CapGroup::Nftables
}

/// The scratch objects a probe may have created and not yet removed. Each
/// one is recorded before the command that creates it runs, and the record
/// is published in a registry for the panic hook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Scratch {
    pub(crate) iptables: String,
    /// iptables accepts `-w SECONDS`.
    pub(crate) wait_option: bool,
    pub(crate) lock_wait: XtablesWait,
    /// The two filter-table chains.
    pub(crate) silly: String,
    pub(crate) silly1: String,
    /// The other tables in which `silly` may exist, in the order they were
    /// used.
    pub(crate) tables: Vec<&'static str>,
    /// The ipset program, while the set `silly` may exist.
    pub(crate) ipset: Option<String>,
    /// The nfacct object `silly` may exist.
    pub(crate) nfacct: bool,
}

impl Scratch {
    /// Remove the objects, ignoring errors: `-F`/`-X` of the two filter
    /// chains, then of `silly` in each other table, then the set and the
    /// nfacct object (which the flushed rules referred to). iptables
    /// commands wait for the xtables lock under the probe's policy. Used by
    /// the probe (at its end, on an error and after a signal) and by the
    /// panic hook.
    // Perl: Config.pm::cleanup_iptables
    pub(crate) fn remove(&self, sys: &dyn System) {
        let ipt = |args: &[&str]| {
            let _ = self.lock_wait.run(sys, &self.iptables, args, self.wait_option);
        };
        for c in [&self.silly, &self.silly1] {
            ipt(&["-F", c]);
            ipt(&["-X", c]);
        }
        for t in &self.tables {
            ipt(&["-t", t, "-F", &self.silly]);
            ipt(&["-t", t, "-X", &self.silly]);
        }
        if let Some(ipset) = &self.ipset {
            let _ = sys.run(ipset, &["-X", &self.silly]);
        }
        if self.nfacct {
            let _ = sys.run("nfacct", &["del", &self.silly]);
        }
    }
}

/// The scratch objects of the probes in progress, by probe id, for
/// [`remove_scratch_objects_before_exit`].
static SCRATCH: Mutex<Vec<(u64, Scratch)>> = Mutex::new(Vec::new());

fn scratch_registry() -> std::sync::MutexGuard<'static, Vec<(u64, Scratch)>> {
    SCRATCH.lock().unwrap_or_else(|e| e.into_inner())
}

/// Publish the current record of probe `id`.
pub(crate) fn register_scratch(id: u64, s: &Scratch) {
    let mut list = scratch_registry();
    match list.iter_mut().find(|(i, _)| *i == id) {
        Some(e) => e.1 = s.clone(),
        None => list.push((id, s.clone())),
    }
}

/// Probe `id`'s objects have been removed.
fn unregister_scratch(id: u64) {
    scratch_registry().retain(|(i, _)| *i != id);
}

/// From the panic hook: remove the scratch objects of a probe that was
/// running, with [`Scratch::remove`]. Skipped if the panic happened while
/// the registry was being changed.
pub fn remove_scratch_objects_before_exit() {
    let list = match SCRATCH.try_lock() {
        Ok(l) => l,
        Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => return,
    };
    for (_, s) in list.iter() {
        s.remove(&crate::system::RealSystem::new());
    }
}

/// The signals that stop a probe (SIGINT, SIGTERM, SIGHUP).
const STOP_SIGNALS: [libc::c_int; 3] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP];

/// Blocks [`STOP_SIGNALS`] in this thread while it lives, so that one that
/// arrives waits until the scratch objects are removed. Dropping it restores
/// the previous mask, which delivers a signal that is pending (the process
/// then ends as the signal's action says). Child processes start with an
/// empty mask (the standard library resets it), so a Ctrl-C still reaches
/// iptables. The compiler probes on its main thread and runs no other
/// threads then, so a signal sent to the process waits here too.
pub(crate) struct SignalBlock {
    old: libc::sigset_t,
}

impl SignalBlock {
    pub(crate) fn new() -> SignalBlock {
        // SAFETY: the sets are plain data initialised by sigemptyset;
        // pthread_sigmask only reads `set` and writes `old`.
        unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            for s in STOP_SIGNALS {
                libc::sigaddset(&mut set, s);
            }
            let mut old: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut old);
            libc::pthread_sigmask(libc::SIG_BLOCK, &set, &mut old);
            SignalBlock { old }
        }
    }

    /// The first stop signal that is pending and was not blocked before.
    pub(crate) fn pending(&self) -> Option<libc::c_int> {
        // SAFETY: `set` is filled by sigpending; sigismember only reads.
        unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            if libc::sigpending(&mut set) != 0 {
                return None;
            }
            STOP_SIGNALS.into_iter().find(|&s| libc::sigismember(&set, s) == 1 && libc::sigismember(&self.old, s) != 1)
        }
    }
}

impl Drop for SignalBlock {
    fn drop(&mut self) {
        // SAFETY: restores the mask saved by `new`.
        unsafe {
            libc::pthread_sigmask(libc::SIG_SETMASK, &self.old, std::ptr::null_mut());
        }
    }
}

/// Why a probe stopped before its end.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Stop {
    /// This command could not get the xtables lock.
    Locked(String),
    /// This signal arrived.
    Signal(libc::c_int),
}

/// Identifies a probe in the registry.
static NEXT_PROBE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

struct Prober<'a> {
    e: &'a ProbeEnv<'a>,
    caps: Capabilities,
    id: u64,
    scratch: Scratch,
    /// The result of `-N silly` in the tables other than filter.
    chains: Vec<(&'static str, bool)>,
    /// Set once the probe must end; no more commands run then.
    stop: Option<Stop>,
    /// The scratch objects have been removed.
    cleaned: bool,
    /// Dropped after `Drop::drop` has removed the objects.
    signals: SignalBlock,
}

/// Removes the scratch objects when probing ends, also with an error.
impl Drop for Prober<'_> {
    fn drop(&mut self) {
        self.cleanup();
    }
}

impl<'a> Prober<'a> {
    /// Block the stop signals, find out whether iptables accepts `-w`
    /// (unless `wait_option` says so already), create the two scratch
    /// chains and check for state match support. `caps` holds what is
    /// known already (it is not probed again).
    // Perl: Config.pm::get_capabilities (-w) and determine_capabilities
    fn start(e: &'a ProbeEnv<'a>, caps: Capabilities, wait_option: Option<bool>) -> std::result::Result<Prober<'a>, StartFailure> {
        let pid = std::process::id();
        let signals = SignalBlock::new();
        let scratch = Scratch {
            iptables: e.iptables.clone(),
            wait_option: false,
            lock_wait: e.lock_wait,
            silly: format!("fooX{}", pid),
            silly1: format!("foo1X{}", pid),
            tables: Vec::new(),
            ipset: None,
            nfacct: false,
        };
        let id = NEXT_PROBE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut p = Prober { e, caps, id, scratch, chains: Vec::new(), stop: None, cleaned: false, signals };
        match wait_option {
            Some(w) => p.scratch.wait_option = w,
            None => p.detect_wait_option(),
        }
        if p.stop.is_some() {
            // nothing was created, and nothing more runs
            p.cleaned = true;
        } else {
            // from here on, dropping p removes the scratch objects
            register_scratch(p.id, &p.scratch);
        }
        let (silly, silly1) = (p.scratch.silly.clone(), p.scratch.silly1.clone());
        p.ipt(&["-N", &silly]);
        p.ipt(&["-N", &silly1]);
        let state = p.a("-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT") || p.a("-m state --state ESTABLISHED,RELATED -j ACCEPT");
        if !state {
            // a lock or signal stop comes first; finishing removes the chains
            let caps = p.finish().map_err(StartFailure::Stopped)?;
            return Err(StartFailure::NotWorking(
                Box::new(caps),
                Error::config(
                    ErrorKind::Capability,
                    format!("Your kernel/iptables ({}) do not include state match support (are you root? otherwise use a capabilities file)", e.iptables),
                    None,
                ),
            ));
        }
        Ok(p)
    }

    /// Does iptables accept `-w SECONDS`? Asked once, with the policy's
    /// wait: a lock held all that time stops the probe.
    fn detect_wait_option(&mut self) {
        let secs = self.e.lock_wait.seconds.to_string();
        if let Some(o) = self.run(&self.e.iptables.clone(), &["-w", &secs, "-n", "-L", "INPUT"]) {
            if xtables_lock_conflict(&o) {
                self.stop = Some(Stop::Locked(format!("{} -w {} -n -L INPUT", self.e.iptables, secs)));
            } else {
                self.scratch.wait_option = o.status == 0;
            }
        }
    }

    /// Remove the scratch objects, restore the signal mask (which delivers
    /// a signal that arrived) and return the capabilities, or why the probe
    /// stopped.
    fn finish(mut self) -> Result<Capabilities> {
        self.cleanup();
        let stop = self.stop.take();
        let caps = std::mem::take(&mut self.caps);
        let iptables = self.e.iptables.clone();
        let secs = self.e.lock_wait.seconds;
        drop(self);
        match stop {
            None => Ok(caps),
            Some(Stop::Locked(cmd)) => Err(Error::config(
                ErrorKind::Capability,
                format!("Can't determine the capabilities: {} could not get the xtables lock within {} seconds (another program is holding it)", cmd, secs),
                None,
            )),
            Some(Stop::Signal(s)) => Err(Error::config(ErrorKind::Capability, format!("Probing the capabilities of {} was interrupted by signal {}", iptables, s), None)),
        }
    }

    /// Remove the scratch objects (once) and withdraw their record.
    fn cleanup(&mut self) {
        if std::mem::replace(&mut self.cleaned, true) {
            return;
        }
        self.scratch.remove(self.e.sys);
        unregister_scratch(self.id);
    }

    /// Change the record of the scratch objects and publish it.
    fn record(&mut self, f: impl FnOnce(&mut Scratch)) {
        f(&mut self.scratch);
        register_scratch(self.id, &self.scratch);
    }

    /// Note a signal that arrived during the last command.
    fn check_signal(&mut self) {
        if self.stop.is_none() {
            if let Some(s) = self.signals.pending() {
                self.stop = Some(Stop::Signal(s));
            }
        }
    }

    /// Run a program (not iptables) unless the probe has stopped; None if
    /// it could not run.
    fn run(&mut self, prog: &str, args: &[&str]) -> Option<CmdOutput> {
        if self.stop.is_some() {
            return None;
        }
        let r = self.e.sys.run(prog, args);
        self.check_signal();
        r.ok().filter(|_| self.stop.is_none())
    }

    /// Run a program; did it succeed?
    fn ok(&mut self, prog: &str, args: &[&str]) -> bool {
        self.run(prog, args).is_some_and(|o| o.status == 0)
    }

    /// Run iptables under the lock policy; did it succeed? A command that
    /// cannot get the lock stops the probe.
    // Perl: qt1
    fn ipt(&mut self, args: &[&str]) -> bool {
        if self.stop.is_some() {
            return false;
        }
        let r = self.e.lock_wait.run(self.e.sys, &self.e.iptables, args, self.scratch.wait_option);
        self.check_signal();
        match r {
            Ok(o) if xtables_lock_conflict(&o) => {
                if self.stop.is_none() {
                    let w = if self.scratch.wait_option { format!(" -w {}", self.e.lock_wait.seconds) } else { String::new() };
                    self.stop = Some(Stop::Locked(format!("{}{} {}", self.e.iptables, w, args.join(" "))));
                }
                false
            }
            Ok(o) => o.status == 0 && self.stop.is_none(),
            Err(_) => false,
        }
    }

    /// `iptables -A silly <rule>`; the rule's words are separated by
    /// white space.
    fn a(&mut self, rule: &str) -> bool {
        let silly = self.scratch.silly.clone();
        let args: Vec<&str> = ["-A", silly.as_str()].into_iter().chain(rule.split_whitespace()).collect();
        self.ipt(&args)
    }

    /// `iptables -t mangle -A silly <rule>`, creating the mangle chain
    /// first if needed.
    fn m(&mut self, rule: &str) -> bool {
        if !self.table_chain("mangle") {
            return false;
        }
        let silly = self.scratch.silly.clone();
        let args: Vec<&str> = ["-t", "mangle", "-A", silly.as_str()].into_iter().chain(rule.split_whitespace()).collect();
        self.ipt(&args)
    }

    /// Create `silly` in `table` unless that was tried before (it is
    /// recorded for the cleanup first). Does the chain exist?
    fn table_chain(&mut self, table: &'static str) -> bool {
        if let Some(&(_, ok)) = self.chains.iter().find(|(t, _)| *t == table) {
            return ok;
        }
        self.record(|s| s.tables.push(table));
        let silly = self.scratch.silly.clone();
        let ok = self.ipt(&["-t", table, "-N", &silly]);
        self.chains.push((table, ok));
        ok
    }

    fn have(&mut self, cap: Cap) -> bool {
        if let Some(v) = self.caps.value(cap) {
            return !v.is_empty();
        }
        if self.stop.is_some() {
            return false;
        }
        let r = self.detect(cap);
        // a result cut short by a stop is not a result
        if self.stop.is_none() {
            self.caps.set_flag(cap, r);
        }
        r
    }

    /// A NAT probe in a `silly` chain of the nat table made for it alone.
    fn nat_probe(&mut self, rule: &str) -> bool {
        if !self.have(Cap::NatEnabled) {
            return false;
        }
        let silly = self.scratch.silly.clone();
        let mut result = false;
        self.record(|s| s.tables.push("nat"));
        if self.ipt(&["-t", "nat", "-N", &silly]) {
            let args: Vec<&str> = ["-t", "nat", "-A", silly.as_str()].into_iter().chain(rule.split_whitespace()).collect();
            result = self.ipt(&args);
            self.ipt(&["-t", "nat", "-F", &silly]);
            if self.ipt(&["-t", "nat", "-X", &silly]) {
                self.record(|s| s.tables.retain(|t| *t != "nat"));
            }
        }
        result
    }

    fn which(&self, prog: &str) -> Option<String> {
        if prog.contains('/') {
            return std::path::Path::new(prog).is_file().then(|| prog.to_string());
        }
        self.e.sys.which(prog).map(|p| p.display().to_string())
    }

    /// Perl: `system( "TOOL ARGS 2>&1 | grep -q PATTERN" ) == 0`: does a
    /// line of the program's output (either stream) match?
    fn output_matches(&mut self, prog: &str, args: &[&str], f: impl Fn(&str) -> bool) -> bool {
        self.run(prog, args).is_some_and(|o| o.stdout.lines().chain(o.stderr.lines()).any(f))
    }

    fn have_helper(&mut self, helper: &str, proto: &str, port: u32) -> bool {
        if self.have(Cap::CtTarget) {
            if !self.table_chain("raw") {
                return false;
            }
            let (silly, port) = (self.scratch.silly.clone(), port.to_string());
            self.ipt(&["-t", "raw", "-A", &silly, "-p", proto, "--dport", &port, "-j", "CT", "--helper", helper])
        } else {
            self.have(Cap::HelperMatch)
        }
    }

    /// Record a `-0` helper name for `helper` when the kernel has it.
    fn zero_helper(&mut self, helper: &str, proto: &str, port: u32) -> bool {
        let zero = format!("{}-0", helper);
        let r = self.have_helper(&zero, proto, port);
        if r {
            self.caps.alias_helper(helper, &zero);
        }
        r
    }

    fn ipset_program(&self) -> Option<String> {
        let ipset = if self.e.ipset.is_empty() { "ipset".to_string() } else { self.e.ipset.clone() };
        self.which(&ipset)
    }

    /// Detects IPSET_MATCH, and sets IPSET_MATCH_NOMATCH and
    /// IPSET_MATCH_COUNTERS along the way.
    fn ipset_match(&mut self) -> bool {
        self.caps.set(Cap::IpsetMatchNomatch, "");
        self.caps.set(Cap::IpsetMatchCounters, "");
        let Some(ipset) = self.ipset_program() else { return false };
        let fam = if self.e.family == Family::Ipv4 { "inet" } else { "inet6" };
        let silly = self.scratch.silly.clone();
        let mut result = false;
        self.record(|s| s.ipset = Some(ipset.clone()));
        self.ok(&ipset, &["-X", &silly]);
        if self.ok(&ipset, &["-N", &silly, "hash:ip", "family", fam]) || self.ok(&ipset, &["-N", &silly, "iphash"]) {
            if self.a(&format!("-m set --match-set {} src -j ACCEPT", silly)) {
                let nm = self.a(&format!("-m set --match-set {} src --return-nomatch -j ACCEPT", silly));
                let ct = self.a(&format!("-m set --match-set {} src --packets-lt 100 -j ACCEPT", silly));
                self.caps.set_flag(Cap::IpsetMatchNomatch, nm);
                self.caps.set_flag(Cap::IpsetMatchCounters, ct);
                self.ipt(&["-F", &silly]);
                result = true;
            }
            if self.ok(&ipset, &["-X", &silly]) {
                self.record(|s| s.ipset = None);
            }
        }
        result
    }

    fn detect(&mut self, cap: Cap) -> bool {
        let v4 = self.e.family == Family::Ipv4;
        let silly = self.scratch.silly.clone();
        let tc = self.e.tc.clone();
        let ip = self.e.ip.clone();
        match cap {
            Cap::NatEnabled => self.ipt(&["-t", "nat", "-L", "-n"]),
            Cap::NatInputChain => self.have(Cap::NatEnabled) && self.ipt(&["-t", "nat", "-L", "INPUT", "-n"]),
            Cap::PersistentSnat => self.nat_probe(&format!("-j SNAT --to-source {} --persistent", if v4 { "1.2.3.4" } else { "2001::1" })),
            Cap::MasqueradeTgt => self.nat_probe("-j MASQUERADE"),
            Cap::NetmapTarget => self.nat_probe(&format!("-j NETMAP --to {}", if v4 { "1.2.3.0/24" } else { "2001::/64" })),
            Cap::Udpliteredirect => self.nat_probe("-p udplite -m multiport --dports 33 -j REDIRECT --to-port 22"),
            Cap::MangleEnabled => self.ipt(&["-t", "mangle", "-L", "-n"]) && self.table_chain("mangle"),
            Cap::ConntrackMatch => self.a(&format!("-m conntrack --ctorigdst {} -j ACCEPT", if v4 { "192.168.1.1" } else { "::1" })),
            Cap::NewConntrackMatch => self.have(Cap::ConntrackMatch) && self.a("-m conntrack -p tcp --ctorigdstport 22 -j ACCEPT"),
            Cap::Multiport => self.a("-p tcp -m multiport --dports 21,22 -j ACCEPT"),
            Cap::Kludgefree => {
                (self.have(Cap::Multiport) && self.a("-p tcp -m multiport --sports 60 -m multiport --dports 99 -j ACCEPT"))
                    || (self.have(Cap::PhysdevMatch) && self.a("-m physdev --physdev-in eth0 -m physdev --physdev-out eth0 -j ACCEPT"))
                    || if v4 {
                        self.a("-m iprange --src-range 192.168.1.5-192.168.1.124 -m iprange --dst-range 192.168.1.5-192.168.1.124 -j ACCEPT")
                    } else {
                        self.a("-m iprange --src-range ::1-::2 -m iprange --dst-range 192.168.1.5-192.168.1.124 -j ACCEPT")
                    }
            }
            Cap::Xmultiport => self.a("-p tcp -m multiport --dports 21:22 -j ACCEPT"),
            Cap::Emultiport => self.a("-p sctp -m multiport --dports 21,22 -j ACCEPT"),
            Cap::PolicyMatch => self.a("-m policy --pol ipsec --mode tunnel --dir in -j ACCEPT"),
            Cap::PhysdevMatch => self.a("-m physdev --physdev-in eth0 -j ACCEPT"),
            Cap::PhysdevBridge => self.a("-m physdev --physdev-is-bridged --physdev-in eth0 --physdev-out eth1 -j ACCEPT"),
            Cap::IprangeMatch => self.a(if v4 { "-m iprange --src-range 192.168.1.5-192.168.1.124 -j ACCEPT" } else { "-m iprange --src-range ::1-::2 -j ACCEPT" }),
            Cap::RecentMatch => self.a("-m recent --update -j ACCEPT"),
            Cap::ReapOption => self.have(Cap::RecentMatch) && self.a("-m recent --rcheck --seconds 10 --reap"),
            Cap::OwnerMatch => self.a("-m owner --uid-owner 0 -j ACCEPT"),
            Cap::OwnerNameMatch => match self.e.sys.user_name(self.e.sys.euid()) {
                Some(n) => {
                    let args = ["-A", silly.as_str(), "-m", "owner", "--uid-owner", n.as_str(), "-j", "ACCEPT"];
                    self.ipt(&args)
                }
                None => false,
            },
            Cap::ConnmarkMatch => self.a("-m connmark --mark 2  -j ACCEPT"),
            Cap::XconnmarkMatch => self.have(Cap::ConnmarkMatch) && self.a("-m connmark --mark 2/0xFF -j ACCEPT"),
            Cap::Ipp2pMatch => self.a("-p tcp -m ipp2p --edk -j ACCEPT"),
            Cap::LengthMatch => self.a("-m length --length 10:20 -j ACCEPT"),
            Cap::EnhancedReject => self.a(if v4 { "-j REJECT --reject-with icmp-host-prohibited" } else { "-j REJECT --reject-with icmp6-adm-prohibited" }),
            Cap::Comments => self.ipt(&["-A", &silly, "-j", "ACCEPT", "-m", "comment", "--comment", "This is a comment"]),
            Cap::HashlimitMatch => self.a(&format!("-m hashlimit --hashlimit-upto 3/min --hashlimit-burst 3 --hashlimit-name {} --hashlimit-mode srcip -j ACCEPT", silly)),
            Cap::Mark => self.have(Cap::MangleEnabled) && self.m("-j MARK --set-mark 1"),
            Cap::Xmark => self.have(Cap::Mark) && self.m("-j MARK --and-mark 0xFF"),
            Cap::Exmark => self.have(Cap::Mark) && self.m("-j MARK --set-mark 1/0xFF"),
            Cap::Connmark => self.have(Cap::MangleEnabled) && self.m("-j CONNMARK --save-mark"),
            Cap::Xconnmark => self.have(Cap::XconnmarkMatch) && self.have(Cap::Xmark) && self.m("-j CONNMARK --save-mark --mask 0xFF"),
            Cap::NewTosMatch => self.m("-m tos --tos 0x10/0xff"),
            Cap::ClassifyTarget => self.have(Cap::MangleEnabled) && self.m("-j CLASSIFY --set-class 1:1"),
            Cap::IpmarkTarget => self.have(Cap::MangleEnabled) && self.m("-j IPMARK --addr src"),
            Cap::TproxyTarget => self.have(Cap::MangleEnabled) && self.m("-p tcp -j TPROXY --on-port 0 --tproxy-mark 1"),
            Cap::MangleForward => self.have(Cap::MangleEnabled) && self.ipt(&["-t", "mangle", "-L", "FORWARD", "-n"]),
            Cap::RawTable => self.ipt(&["-t", "raw", "-L", "-n"]),
            Cap::IpsetMatch => self.ipset_match(),
            Cap::IpsetMatchNomatch | Cap::IpsetMatchCounters => {
                if !self.have(Cap::IpsetMatch) {
                    return false;
                }
                // IPSET_MATCH known already (a capabilities file): probe the set match now
                if self.caps.value(cap).is_none() {
                    self.ipset_match();
                }
                self.caps.value(cap).is_some_and(|v| !v.is_empty())
            }
            Cap::IpsetV5 => match self.ipset_program() {
                Some(ipset) => {
                    self.record(|s| s.ipset = Some(ipset.clone()));
                    self.ok(&ipset, &["-X", &silly]);
                    let r = self.ok(&ipset, &["-N", &silly, "hash:ip", "family", "inet"]);
                    if r && self.ok(&ipset, &["-X", &silly]) {
                        self.record(|s| s.ipset = None);
                    }
                    r
                }
                None => false,
            },
            Cap::Addrtype => self.a("-m addrtype --src-type BROADCAST -j ACCEPT"),
            Cap::TarpitTarget => self.a("-p tcp -j TARPIT"),
            Cap::TcpmssMatch => self.a("-p tcp --tcp-flags SYN,RST SYN -m tcpmss --mss 1000:1500 -j ACCEPT"),
            Cap::NfqueueTarget => self.a("-j NFQUEUE --queue-num 4"),
            Cap::RealmMatch => self.a("-m realm --realm 1"),
            Cap::HelperMatch => self.a("-p tcp --dport 21 -m helper --helper ftp"),
            Cap::AmandaHelper => self.have_helper("amanda", "udp", 10080),
            Cap::Ftp0Helper => self.zero_helper("ftp", "tcp", 21),
            Cap::FtpHelper => self.have_helper("ftp", "tcp", 21) || self.have(Cap::Ftp0Helper),
            Cap::H323Helper => self.have_helper("RAS", "udp", 1719),
            Cap::Irc0Helper => self.zero_helper("irc", "tcp", 6667),
            Cap::IrcHelper => self.have_helper("irc", "tcp", 6667) || self.have(Cap::Irc0Helper),
            Cap::NetbiosNsHelper => self.have_helper("netbios-ns", "udp", 137),
            Cap::PptpHelper => self.have_helper("pptp", "tcp", 1729),
            Cap::Sane0Helper => self.zero_helper("sane", "tcp", 6566),
            Cap::SaneHelper => self.have_helper("sane", "tcp", 6566) || self.have(Cap::Sane0Helper),
            Cap::Sip0Helper => self.zero_helper("sip", "udp", 5060),
            Cap::SipHelper => self.have_helper("sip", "udp", 5060) || self.have(Cap::Sip0Helper),
            Cap::SnmpHelper => self.have_helper("snmp", "udp", 161),
            Cap::Tftp0Helper => self.zero_helper("tftp", "udp", 69),
            Cap::TftpHelper => self.have_helper("tftp", "udp", 69) || self.have(Cap::Tftp0Helper),
            Cap::ConnlimitMatch => self.a("-m connlimit --connlimit-above 8"),
            Cap::TimeMatch => self.a("-m time --timestart 11:00"),
            Cap::GotoTarget => {
                let silly1 = self.scratch.silly1.clone();
                self.ipt(&["-A", &silly, "-g", &silly1])
            }
            Cap::LogTarget => self.a("-j LOG"),
            Cap::NflogTarget => self.a("-j NFLOG"),
            Cap::NflogSize => self.have(Cap::NflogTarget) && self.a("-j NFLOG --nflog-size 64"),
            Cap::LogmarkTarget => self.a("-j LOGMARK"),
            Cap::FlowFilter => !tc.is_empty() && self.output_matches(&tc, &["filter", "add", "flow", "help"], |l| l.starts_with("Usage")),
            Cap::BasicFilter => !tc.is_empty() && self.output_matches(&tc, &["filter", "add", "basic", "help"], |l| l.starts_with("Usage")),
            Cap::ConnmarkAction => !tc.is_empty() && self.output_matches(&tc, &["action", "add", "connmark", "help"], |l| l.starts_with("Usage")),
            Cap::BasicEmatch => !tc.is_empty() && self.have(Cap::BasicFilter) && self.output_matches(&tc, &["filter", "add", "basic", "help"], |l| l.contains("match")),
            Cap::FwmarkRtMask => !ip.is_empty() && self.output_matches(&ip, &["rule", "add", "help"], |l| l.contains("/MASK")),
            Cap::MarkAnywhere => self.a("-j MARK --set-mark 5"),
            Cap::HeaderMatch => self.a("-m ipv6header --header 255 -j ACCEPT"),
            Cap::AccountTarget => self.a(&format!("-j ACCOUNT --addr {} --tname {}", if v4 { "192.168.1.0/29" } else { "1::/122" }, silly)),
            Cap::ConditionMatch => self.a("-m condition --condition foo"),
            Cap::AuditTarget => self.a("-j AUDIT --type drop"),
            Cap::IptablesS => self.ipt(&["-S", "INPUT"]),
            Cap::CtTarget => {
                if self.have(Cap::RawTable) {
                    self.table_chain("raw");
                    self.ipt(&["-t", "raw", "-A", &silly, "-j", "CT", "--notrack"])
                } else {
                    false
                }
            }
            Cap::StatisticMatch => self.a("-m statistic --mode nth --every 2 --packet 1"),
            Cap::ImqTarget => self.have(Cap::MangleEnabled) && self.m("-j IMQ --todev 0"),
            Cap::DscpMatch => self.have(Cap::MangleEnabled) && self.m("-m dscp --dscp 0"),
            Cap::DscpTarget => self.have(Cap::MangleEnabled) && self.m("-j DSCP --set-dscp 0"),
            Cap::RpfilterMatch => self.have(Cap::MangleEnabled) && self.m("-m rpfilter"),
            Cap::NfacctMatch => {
                self.record(|s| s.nfacct = true);
                if self.ok("nfacct", &["add", &silly]) {
                    let r = self.a(&format!("-m nfacct --nfacct-name {}", silly));
                    self.ipt(&["-D", &silly, "-m", "nfacct", "--nfacct-name", &silly]);
                    if self.ok("nfacct", &["del", &silly]) {
                        self.record(|s| s.nfacct = false);
                    }
                    r
                } else {
                    false
                }
            }
            Cap::GeoipMatch => self.a("-m geoip --src-cc US"),
            Cap::ChecksumTarget => self.have(Cap::MangleEnabled) && self.m("-j CHECKSUM --checksum-fill"),
            Cap::Arptablesjf => {
                let a = if self.e.arptables.is_empty() { self.which("arptables") } else { self.which(&self.e.arptables) };
                match a {
                    Some(a) => self.ok(&a, &["-L", "OUT"]),
                    None => false,
                }
            }
            Cap::IfaceMatch => self.a("-m iface --iface lo --loopback"),
            Cap::TcpmssTarget => self.a("-p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu"),
            Cap::CpuFanout => self.have(Cap::NfqueueTarget) && self.a("-j NFQUEUE --queue-balance 0:3 --queue-cpu-fanout"),
            Cap::RestoreWaitOption => {
                // Perl: `$iptables-restore --wait < /dev/null 2>&1` prints nothing
                let r = self.e.sys.run_input(&format!("{}-restore", self.e.iptables), &["--wait"], "");
                self.check_signal();
                matches!(r, Ok(o) if o.stdout.is_empty() && o.stderr.is_empty()) && self.stop.is_none()
            }
            // set by determine_capabilities or the nftables probe, or never
            // available
            Cap::IptablesAvailable
            | Cap::NftAvailable
            | Cap::NftVersion
            | Cap::NftJson
            | Cap::NftNat
            | Cap::NftFib
            | Cap::NftRegBitwise
            | Cap::NftLogPrefixMax
            | Cap::NftConnlimit
            | Cap::NftXfrm
            | Cap::NftNflog
            | Cap::NftQueue
            | Cap::NftTproxy
            | Cap::NftSocket
            | Cap::NftBridge
            | Cap::NftArp
            | Cap::NftSecmark
            | Cap::Capversion
            | Cap::Kernelversion
            | Cap::LogOptions
            | Cap::WaitOption
            | Cap::OldConntrackMatch
            | Cap::OldIpp2pMatch
            | Cap::OldHlMatch
            | Cap::OldIpsetMatch
            | Cap::UlogTarget => false,
        }
    }
}

/// Kernel version as Perl computes it from `uname -r`.
// Perl: Config.pm::determine_kernelversion
pub fn kernel_version(release: &str) -> Result<String> {
    let nums: Vec<u32> = release.split(|c: char| !c.is_ascii_digit()).take(3).map(|s| s.parse().unwrap_or(0)).collect();
    let parts: Vec<&str> = release.splitn(4, |c: char| !c.is_ascii_digit()).collect();
    if parts.len() >= 3 && !parts[0].is_empty() && !parts[1].is_empty() && !parts[2].is_empty() {
        Ok(format!("{}{:02}{:02}", nums[0], nums[1], nums[2]))
    } else if parts.len() >= 2 && !parts[0].is_empty() && !parts[1].is_empty() {
        Ok(format!("{}{:02}00", nums[0], nums[1]))
    } else {
        Err(Error::config(ErrorKind::InvalidValue, format!("Unrecognized Kernel Version Format ({})", release.trim()), None))
    }
}

/// The capabilities probed with tc or ip alone, without iptables: as
/// [`Prober::detect`] probes them.
fn probe_tools(e: &ProbeEnv, caps: &mut Capabilities) {
    let usage = |prog: &str, args: &[&str], f: &dyn Fn(&str) -> bool| -> bool {
        !prog.is_empty() && e.sys.run(prog, args).is_ok_and(|o| o.stdout.lines().chain(o.stderr.lines()).any(f))
    };
    let (tc, ip) = (e.tc.as_str(), e.ip.as_str());
    let basic = usage(tc, &["filter", "add", "basic", "help"], &|l| l.starts_with("Usage"));
    caps.set_flag(Cap::FlowFilter, usage(tc, &["filter", "add", "flow", "help"], &|l| l.starts_with("Usage")));
    caps.set_flag(Cap::BasicFilter, basic);
    caps.set_flag(Cap::ConnmarkAction, usage(tc, &["action", "add", "connmark", "help"], &|l| l.starts_with("Usage")));
    caps.set_flag(Cap::BasicEmatch, basic && usage(tc, &["filter", "add", "basic", "help"], &|l| l.contains("match")));
    caps.set_flag(Cap::FwmarkRtMask, usage(ip, &["rule", "add", "help"], &|l| l.contains("/MASK")));
}

/// Probe all capabilities: nftables first, then iptables (see the module
/// comment).
// Perl: Config.pm::determine_capabilities (+ lazy detect_capability)
pub fn determine_capabilities(e: &ProbeEnv) -> Result<Capabilities> {
    let mut caps = Capabilities::new();
    caps.set(Cap::Capversion, CAPVERSION);
    caps.set(Cap::Kernelversion, &kernel_version(&e.sys.uname_release())?);
    super::nftprobe::probe(e.family, &e.nft, e.sys, &mut caps);
    if e.iptables.is_empty() {
        return Ok(without_iptables(e, caps, format!("Can't find {} executable", e.family.tool_name())));
    }
    caps.set_flag(Cap::IptablesAvailable, true);
    let mut p = match Prober::start(e, caps, None) {
        Ok(p) => p,
        Err(StartFailure::NotWorking(caps, why)) if e.iptables_optional => return Ok(without_iptables(e, *caps, why.to_string())),
        Err(f) => return Err(f.into()),
    };
    // Perl: $capabilities{WAIT_OPTION} = $iptablesw
    let wait = p.scratch.wait_option;
    p.caps.set_flag(Cap::WaitOption, wait);
    for &cap in Cap::ALL.iter().filter(|c| !matches!(c, Cap::Capversion | Cap::Kernelversion | Cap::LogOptions | Cap::WaitOption)) {
        if p.stop.is_some() {
            break;
        }
        p.have(cap);
    }
    let mut caps = p.finish()?;
    caps.loaded = true;
    Ok(caps)
}

/// The capabilities without iptables (`why` it is not used): the
/// iptables group None and empty, the tc and ip capabilities probed, and
/// every capability that is still unknown empty.
fn without_iptables(e: &ProbeEnv, mut caps: Capabilities, why: String) -> Capabilities {
    caps.set_flag(Cap::IptablesAvailable, false);
    caps.iptables_unusable = Some(why);
    probe_tools(e, &mut caps);
    for &cap in Cap::ALL {
        if caps.value(cap).is_none() {
            caps.set(cap, "");
        }
    }
    caps.loaded = true;
    caps
}

/// Probes, one at a time and when first needed, the capabilities that a
/// capabilities file does not list. Kept by [`Capabilities`]; holds what a
/// [`ProbeEnv`] borrows.
pub struct LazyProbe {
    pub family: Family,
    pub iptables: String,
    pub ipset: String,
    pub tc: String,
    pub ip: String,
    pub arptables: String,
    pub lock_wait: XtablesWait,
    /// As [`ProbeEnv::iptables_optional`]: an iptables program that does
    /// not work leaves the capabilities absent instead of failing.
    pub iptables_optional: bool,
    pub sys: Rc<dyn System>,
    /// Whether iptables accepts `-w SECONDS`, once the first probe has found
    /// out.
    pub wait_option: std::cell::Cell<Option<bool>>,
}

impl std::fmt::Debug for LazyProbe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LazyProbe").field("family", &self.family).field("iptables", &self.iptables).finish_non_exhaustive()
    }
}

impl LazyProbe {
    /// Probe `cap` (and what its probe depends on) with scratch objects of
    /// its own, removed before this returns. `known` holds the capabilities
    /// known so far, which are not probed again; the result adds what was
    /// found. When iptables does not work and is optional, every capability
    /// that is still unknown is absent (the tc and ip ones probed), so no
    /// other probe runs.
    pub(crate) fn probe(&self, cap: Cap, known: Capabilities) -> Result<Capabilities> {
        let e = ProbeEnv {
            family: self.family,
            iptables: self.iptables.clone(),
            nft: String::new(),
            ipset: self.ipset.clone(),
            tc: self.tc.clone(),
            ip: self.ip.clone(),
            arptables: self.arptables.clone(),
            lock_wait: self.lock_wait,
            iptables_optional: self.iptables_optional,
            sys: &*self.sys,
        };
        let mut p = match Prober::start(&e, known, self.wait_option.get()) {
            Ok(p) => p,
            Err(StartFailure::NotWorking(known, why)) if self.iptables_optional => return Ok(without_iptables(&e, *known, why.to_string())),
            Err(f) => return Err(f.into()),
        };
        self.wait_option.set(Some(p.scratch.wait_option));
        p.have(cap);
        p.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::FakeSystem;

    /// The lock policy of the tests: one attempt, no waiting.
    const NO_WAIT: XtablesWait = XtablesWait { seconds: 1, interval: std::time::Duration::from_secs(1) };

    fn ok() -> CmdOutput {
        CmdOutput { status: 0, stdout: String::new(), stderr: String::new() }
    }

    fn locked() -> CmdOutput {
        CmdOutput { status: 4, stdout: String::new(), stderr: "Another app is currently holding the xtables lock. Perhaps you want to use the -w option?\n".into() }
    }

    fn env(sys: &dyn System) -> ProbeEnv<'_> {
        ProbeEnv { family: Family::Ipv4, iptables: "iptables".into(), nft: String::new(), ipset: String::new(), tc: String::new(), ip: String::new(), arptables: String::new(), lock_wait: NO_WAIT, iptables_optional: false, sys }
    }

    /// `iptables` accepts the scratch chains and the state match.
    fn base_system() -> FakeSystem {
        let mut sys = FakeSystem::new();
        let pid = std::process::id();
        for cmd in [format!("iptables -N fooX{}", pid), format!("iptables -N foo1X{}", pid), format!("iptables -A fooX{} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT", pid)] {
            sys.commands.insert(cmd, ok());
        }
        sys
    }

    #[test]
    fn kernel_versions() {
        assert_eq!(kernel_version("6.12.112-amd64").unwrap(), "612112");
        assert_eq!(kernel_version("5.4").unwrap(), "50400");
        assert!(kernel_version("x").is_err());
    }

    #[test]
    fn probing_without_state_match_is_an_error() {
        let sys = FakeSystem::new();
        let e = determine_capabilities(&env(&sys)).unwrap_err();
        assert!(e.to_string().contains("do not include state match support"), "{}", e);
        // the scratch chains are removed on the error path too
        let pid = std::process::id();
        let log = sys.log.borrow();
        for c in [format!("fooX{}", pid), format!("foo1X{}", pid)] {
            for op in ["-F", "-X"] {
                let cmd = format!("iptables {} {}", op, c);
                assert!(log.contains(&cmd), "{} not in {:?}", cmd, log);
            }
        }
        // no shell is involved
        assert!(!log.iter().any(|l| l.starts_with("sh: ")), "{:?}", log);
    }

    #[test]
    fn probes_use_the_scratch_chain() {
        let mut sys = base_system();
        let pid = std::process::id();
        for cmd in [format!("iptables -A fooX{} -p tcp -m multiport --dports 21,22 -j ACCEPT", pid), "iptables -t nat -L -n".to_string(), format!("iptables -A fooX{} -j ACCEPT -m comment --comment This is a comment", pid)] {
            sys.commands.insert(cmd, ok());
        }
        let c = determine_capabilities(&env(&sys)).unwrap();
        assert!(c.have(Cap::Multiport));
        assert!(c.have(Cap::NatEnabled));
        assert!(!c.have(Cap::Xmultiport));
        // the comment is one argument
        assert!(c.have(Cap::Comments));
        assert_eq!(c.value(Cap::Kernelversion), Some("612112"));
        // without -w
        assert!(!c.have(Cap::WaitOption));
        let log = sys.log.borrow();
        assert_eq!(log[0], "iptables -w 1 -n -L INPUT");
        assert!(log[1..].iter().all(|l| !l.contains(" -w ")), "{:?}", log);
    }

    #[test]
    fn the_wait_option_is_detected_once_and_used_everywhere() {
        let mut sys = FakeSystem::new();
        let pid = std::process::id();
        sys.commands.insert("/opt/x tables/iptables -w 1 -n -L INPUT".into(), ok());
        for cmd in [format!("-N fooX{}", pid), format!("-N foo1X{}", pid), format!("-A fooX{} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT", pid), "-t nat -L -n".into()] {
            sys.commands.insert(format!("/opt/x tables/iptables -w 1 {}", cmd), ok());
        }
        let mut e = env(&sys);
        // a program name with a space works: no shell
        e.iptables = "/opt/x tables/iptables".into();
        let c = determine_capabilities(&e).unwrap();
        assert!(c.have(Cap::WaitOption));
        assert!(c.have(Cap::NatEnabled));
        let log = sys.log.borrow();
        let ipt: Vec<&String> = log.iter().filter(|l| l.starts_with("/opt/x tables/iptables ")).collect();
        assert!(ipt.len() > 50, "{:?}", ipt);
        assert!(ipt.iter().all(|l| l.starts_with("/opt/x tables/iptables -w 1 ")), "{:?}", ipt);
        assert_eq!(ipt.iter().filter(|l| l.ends_with(" -n -L INPUT")).count(), 1);
    }

    #[test]
    fn a_held_lock_is_an_error_not_an_absent_capability() {
        // while detecting -w
        let mut sys = FakeSystem::new();
        sys.commands.insert("iptables -w 1 -n -L INPUT".into(), locked());
        let e = determine_capabilities(&env(&sys)).unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::Capability));
        assert_eq!(
            e.to_string(),
            "Can't determine the capabilities: iptables -w 1 -n -L INPUT could not get the xtables lock within 1 seconds (another program is holding it)"
        );
        // nothing was created, so nothing else ran
        assert_eq!(*sys.log.borrow(), ["iptables -w 1 -n -L INPUT"]);
        // in the middle of the probe: the probe stops there and cleans up
        let mut sys = base_system();
        let pid = std::process::id();
        let multiport = format!("iptables -A fooX{} -p tcp -m multiport --dports 21,22 -j ACCEPT", pid);
        sys.commands.insert(multiport.clone(), locked());
        let e = determine_capabilities(&env(&sys)).unwrap_err();
        assert!(e.to_string().contains(&format!("{} could not get the xtables lock", multiport)), "{}", e);
        let log = sys.log.borrow();
        let at = log.iter().position(|l| *l == multiport).unwrap();
        // only the cleanup follows
        assert_eq!(log[at + 1..], [format!("iptables -F fooX{}", pid), format!("iptables -X fooX{}", pid), format!("iptables -F foo1X{}", pid), format!("iptables -X foo1X{}", pid)]);
    }

    #[test]
    fn tool_help_probes_read_both_streams() {
        // Perl: `TOOL ... help 2>&1 | grep -q PATTERN`
        let mut sys = base_system();
        let usage = |stdout: &str, stderr: &str| CmdOutput { status: 255, stdout: stdout.into(), stderr: stderr.into() };
        sys.commands.insert("/sbin/tc filter add flow help".into(), usage("", "Usage: ... flow ...\n"));
        sys.commands.insert("/sbin/tc filter add basic help".into(), usage("Usage: ... basic [ match EMATCH_TREE ]\n", ""));
        sys.commands.insert("/sbin/tc action add connmark help".into(), usage("", "bad action\n"));
        sys.commands.insert("/sbin/ip rule add help".into(), usage("", "Usage: ip rule ...\n  fwmark FWMARK[/MASK]\n"));
        let mut e = env(&sys);
        (e.tc, e.ip) = ("/sbin/tc".into(), "/sbin/ip".into());
        let c = determine_capabilities(&e).unwrap();
        assert!(c.have(Cap::FlowFilter));
        assert!(c.have(Cap::BasicFilter));
        assert!(c.have(Cap::BasicEmatch));
        assert!(c.have(Cap::FwmarkRtMask));
        assert!(!c.have(Cap::ConnmarkAction));
    }

    #[test]
    fn scratch_objects_are_recorded_before_they_exist() {
        // ipset and nfacct programs that work; record the registry as each
        // object is created
        let mut sys = base_system();
        let pid = std::process::id();
        let silly = format!("fooX{}", pid);
        sys.programs.push("ipset".into());
        for cmd in [format!("/usr/sbin/ipset -N {} hash:ip family inet", silly), format!("/usr/sbin/ipset -X {}", silly), format!("nfacct add {}", silly), format!("nfacct del {}", silly), "iptables -t mangle -L -n".into(), format!("iptables -t mangle -N {}", silly), "iptables -t raw -L -n".into(), format!("iptables -t raw -N {}", silly), format!("iptables -t raw -A {} -j CT --notrack", silly)] {
            sys.commands.insert(cmd, ok());
        }
        let c = determine_capabilities(&env(&sys)).unwrap();
        assert!(c.have(Cap::MangleEnabled) && c.have(Cap::CtTarget) && c.have(Cap::IpsetV5) && !c.have(Cap::NfacctMatch));
        let log = sys.log.borrow();
        // the cleanup at the end: filter chains, then the other tables in
        // the order they were used; the set and the nfacct object were
        // removed by their probes
        let tail: Vec<&str> = log[log.len() - 8..].iter().map(String::as_str).collect();
        assert_eq!(
            tail,
            [
                format!("iptables -F {}", silly),
                format!("iptables -X {}", silly),
                format!("iptables -F foo1X{}", pid),
                format!("iptables -X foo1X{}", pid),
                format!("iptables -t mangle -F {}", silly),
                format!("iptables -t mangle -X {}", silly),
                format!("iptables -t raw -F {}", silly),
                format!("iptables -t raw -X {}", silly),
            ]
        );
        assert!(log.contains(&format!("nfacct del {}", silly)));
    }

    #[test]
    fn the_cleanup_removes_every_recorded_object() {
        let sys = FakeSystem::new();
        let s = Scratch {
            iptables: "/x/iptables".into(),
            wait_option: true,
            lock_wait: NO_WAIT,
            silly: "fooX7".into(),
            silly1: "foo1X7".into(),
            tables: vec!["mangle", "nat"],
            ipset: Some("/x/ipset".into()),
            nfacct: true,
        };
        s.remove(&sys);
        assert_eq!(
            *sys.log.borrow(),
            [
                "/x/iptables -w 1 -F fooX7",
                "/x/iptables -w 1 -X fooX7",
                "/x/iptables -w 1 -F foo1X7",
                "/x/iptables -w 1 -X foo1X7",
                "/x/iptables -w 1 -t mangle -F fooX7",
                "/x/iptables -w 1 -t mangle -X fooX7",
                "/x/iptables -w 1 -t nat -F fooX7",
                "/x/iptables -w 1 -t nat -X fooX7",
                "/x/ipset -X fooX7",
                "nfacct del fooX7",
            ]
        );
    }

    /// iptables as a link to a busybox without the applet: every command
    /// fails with status 127.
    fn applet_not_found() -> CmdOutput {
        CmdOutput { status: 127, stdout: String::new(), stderr: "iptables: applet not found\n".into() }
    }

    /// An iptables program that does not work: an error with the iptables
    /// back end, as no iptables with the nftables back end (the
    /// capabilities of nft, tc and ip are still probed, the iptables group
    /// is None and empty, and the scratch chains are removed either way).
    #[test]
    fn an_iptables_that_does_not_work() {
        let mut sys = FakeSystem::new();
        sys.program_output.insert("iptables".into(), applet_not_found());
        sys.program_output.insert("nft".into(), ok());
        sys.commands.insert("tc filter add basic help".into(), CmdOutput { status: 0, stdout: String::new(), stderr: "Usage: ... match\n".into() });
        let mut e = env(&sys);
        e.nft = "nft".into();
        e.tc = "tc".into();
        let err = determine_capabilities(&e).unwrap_err();
        assert!(err.to_string().contains("Your kernel/iptables (iptables) do not include state match support"), "{}", err);
        e.iptables_optional = true;
        let c = determine_capabilities(&e).unwrap();
        assert!(c.loaded);
        assert_eq!(c.value(Cap::IptablesAvailable), Some(""));
        assert!(c.iptables_unusable.as_deref().is_some_and(|w| w.contains("do not include state match support")), "{:?}", c.iptables_unusable);
        assert!(c.have(Cap::NftAvailable) && c.have(Cap::NftNat) && c.have(Cap::FtpHelper));
        assert!(c.have(Cap::BasicFilter) && c.have(Cap::BasicEmatch));
        for cap in [Cap::Multiport, Cap::ConntrackMatch, Cap::WaitOption, Cap::MangleEnabled] {
            assert_eq!(c.value(cap), Some(""), "{}", cap.name());
        }
        let pid = std::process::id();
        let log = sys.log.borrow();
        for cmd in [format!("iptables -F fooX{}", pid), format!("iptables -X foo1X{}", pid)] {
            assert_eq!(log.iter().filter(|l| **l == cmd).count(), 2, "{} in {:?}", cmd, log);
        }
        // nothing but the start of the probe ran with the broken program
        assert!(!log.iter().any(|l| l.contains("multiport")), "{:?}", log);
    }

    /// A lock held during the start is an error with either back end: the
    /// program works.
    #[test]
    fn a_held_lock_is_an_error_with_either_back_end() {
        let mut sys = FakeSystem::new();
        sys.program_output.insert("iptables".into(), locked());
        for optional in [false, true] {
            let mut e = env(&sys);
            e.iptables_optional = optional;
            let err = determine_capabilities(&e).unwrap_err();
            assert!(err.to_string().contains("could not get the xtables lock"), "{}", err);
        }
    }

    #[test]
    fn a_blocked_signal_waits_until_the_block_ends() {
        let b = SignalBlock::new();
        assert_eq!(b.pending(), None);
        // SAFETY: a signal to this thread, which blocks it
        unsafe { libc::pthread_kill(libc::pthread_self(), libc::SIGHUP) };
        assert_eq!(b.pending(), Some(libc::SIGHUP));
        // take it back before the block ends (it would end the test run)
        unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, libc::SIGHUP);
            let ts = libc::timespec { tv_sec: 1, tv_nsec: 0 };
            assert_eq!(libc::sigtimedwait(&set, std::ptr::null_mut(), &ts), libc::SIGHUP);
        }
        assert_eq!(b.pending(), None);
    }

    #[test]
    fn a_capability_the_file_lacks_is_probed_when_needed() {
        let pid = std::process::id();
        let mut sys = base_system();
        sys.commands.insert(format!("iptables -A fooX{} -p tcp -m multiport --dports 21,22 -j ACCEPT", pid), ok());
        let sys = Rc::new(sys);
        let text = include_str!("../../tests/fixtures/capabilities/ipv4.capabilities").replace("\nMULTIPORT=Yes\n", "\n").replace("\nXMULTIPORT=Yes\n", "\n");
        let c = Capabilities::parse(&text, "caps", &mut Vec::new()).unwrap();
        // without a probe they are absent, as the file reader always had it
        assert!(!c.have(Cap::Multiport));
        let lazy = LazyProbe { family: Family::Ipv4, iptables: "iptables".into(), ipset: String::new(), tc: String::new(), ip: String::new(), arptables: String::new(), lock_wait: NO_WAIT, iptables_optional: false, sys: sys.clone(), wait_option: Default::default() };
        let mut c = Capabilities::parse(&text, "caps", &mut Vec::new()).unwrap();
        c.probe_lacking(lazy);
        assert!(sys.log.borrow().is_empty());
        // listed: no probe
        assert!(c.have(Cap::Comments));
        assert!(sys.log.borrow().is_empty());
        // not listed: probed once, with scratch chains of its own
        assert!(c.have(Cap::Multiport));
        assert!(c.have(Cap::Multiport));
        assert!(!c.have(Cap::Xmultiport));
        let log = sys.log.borrow().clone();
        assert_eq!(log.iter().filter(|l| l.contains("--dports 21,22")).count(), 1);
        assert_eq!(log.iter().filter(|l| l.ends_with(&format!("-N fooX{}", pid))).count(), 2);
        assert_eq!(log.iter().filter(|l| l.ends_with(&format!("-X fooX{}", pid))).count(), 2);
        // -w was looked for once
        assert_eq!(log.iter().filter(|l| l.ends_with(" -n -L INPUT")).count(), 1);
        assert!(c.take_probe_failure().is_none());
        // a probe that fails: absent, and the failure is kept for the compile
        let failing = Rc::new(FakeSystem::new());
        let lazy = LazyProbe { family: Family::Ipv4, iptables: "iptables".into(), ipset: String::new(), tc: String::new(), ip: String::new(), arptables: String::new(), lock_wait: NO_WAIT, iptables_optional: false, sys: failing.clone(), wait_option: Default::default() };
        let mut c = Capabilities::parse(&text, "caps", &mut Vec::new()).unwrap();
        c.probe_lacking(lazy);
        assert!(!c.have(Cap::Multiport));
        let runs = failing.log.borrow().len();
        // not tried again
        assert!(!c.have(Cap::Xmultiport));
        assert_eq!(failing.log.borrow().len(), runs);
        let e = c.require(Cap::Multiport, "x", false, None).unwrap_err();
        assert!(e.to_string().contains("do not include state match support"), "{}", e);
        assert_eq!(c.take_probe_failure().unwrap().to_string(), e.to_string());
        assert!(c.take_probe_failure().is_none());
        // with the nftables back end an iptables that does not work leaves
        // the capabilities absent, with no failure and no other probe
        let mut broken = FakeSystem::new();
        broken.program_output.insert("iptables".into(), applet_not_found());
        let broken = Rc::new(broken);
        let lazy = LazyProbe { family: Family::Ipv4, iptables: "iptables".into(), ipset: String::new(), tc: String::new(), ip: String::new(), arptables: String::new(), lock_wait: NO_WAIT, iptables_optional: true, sys: broken.clone(), wait_option: Default::default() };
        let mut c = Capabilities::parse(&text, "caps", &mut Vec::new()).unwrap();
        c.probe_lacking(lazy);
        assert!(!c.have(Cap::Multiport));
        let runs = broken.log.borrow().len();
        assert!(runs > 0);
        assert!(!c.have(Cap::Xmultiport));
        assert_eq!(broken.log.borrow().len(), runs);
        // listed capabilities keep the file's values
        assert!(c.have(Cap::Comments));
        assert!(c.require(Cap::Comments, "x", false, None).is_ok());
        assert!(c.take_probe_failure().is_none());
    }
}
