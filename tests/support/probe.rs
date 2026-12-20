// SPDX-License-Identifier: GPL-2.0-or-later
//! The probes of the packet tests (`tests/packets.rs`): TCP connections,
//! UDP datagrams and ICMP/ICMPv6 echo requests sent between network
//! namespaces through a loaded firewall, and what became of each.
//!
//! [`Spec`] is the list of probes and of the addresses to listen on, in a
//! line format the test driver writes and the helper reads. [`run`] runs
//! inside the namespaces (the test binary started with `--probe-helper`
//! inside `unshare`): one thread per namespace listens on every address of
//! that namespace and every probe port (TCP and UDP) and reads ICMP with a
//! raw socket; the probes run in threads that enter the source namespace
//! (`setns`). Each probe carries its number (`P<id>`) in its data, so an
//! arrival is matched to its probe whatever address translation happened on
//! the way.
//!
//! The result of a probe is one line:
//! `<proto> <source> -> <address> <port>: <outcome>[; at <ns> <address> <port> from <peer>]...`
//! The outcome is what the sender saw: `open` (TCP connected), `reset`
//! (TCP refused with a reset), `reply` (an answer came back; `reply from X`
//! when it came from another address), `icmp <type>/<code> from <X>` (an
//! ICMP error, with the address that sent it), `timeout` (nothing came
//! back), `dropped` (the sender's own kernel refused to send it with EPERM:
//! the firewall's ruleset stopped one of its own packets) or `error <errno>`. The `at` parts are the arrivals: the
//! namespace, the address and port the probe arrived at (after DNAT or
//! REDIRECT) and the source address it arrived from (after SNAT). Nothing
//! in a line depends on the run (no source ports, no times), so two runs of
//! the same firewall give the same lines.
//!
//! Only `libc` and the standard library; no packet capture. The results do
//! not include logging (not readable in an unprivileged namespace) or rate
//! limits beyond what a single probe shows.

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long a probe waits for an answer.
pub const WAIT: Duration = Duration::from_millis(1500);
/// How many probes run at once.
pub const BATCH: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Proto {
    Tcp,
    Udp,
    Icmp,
}

impl Proto {
    pub fn name(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
            Proto::Icmp => "icmp",
        }
    }

    fn read(s: &str) -> Option<Proto> {
        match s {
            "tcp" => Some(Proto::Tcp),
            "udp" => Some(Proto::Udp),
            "icmp" => Some(Proto::Icmp),
            _ => None,
        }
    }
}

/// One probe: from namespace `src_ns` (bound to `src`, or to the address
/// the routing picks), to `dst` and `port` (0 for ICMP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    pub id: u32,
    pub proto: Proto,
    pub src_ns: String,
    pub src: Option<IpAddr>,
    pub dst: IpAddr,
    pub port: u16,
}

impl Probe {
    /// The start of the probe's result line: `<proto> <source> -> <dst> <port>`.
    pub fn label(&self) -> String {
        let src = match self.src {
            Some(a) => format!("{} {}", self.src_ns, a),
            None => self.src_ns.clone(),
        };
        format!("{} {} -> {} {}", self.proto.name(), src, self.dst, self.port)
    }
}

/// A namespace: its name and the file that holds it (`/run/netns/<name>`);
/// `None` for the namespace the helper starts in (the firewall's).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Namespace {
    pub name: String,
    pub path: Option<String>,
    /// The addresses to listen on.
    pub addresses: Vec<IpAddr>,
}

/// What the helper does: the namespaces, the ports to listen on, the probes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Spec {
    pub namespaces: Vec<Namespace>,
    pub ports: Vec<u16>,
    pub probes: Vec<Probe>,
}

impl Spec {
    /// The line format: `ns <name> <path|-> <address>...`, `ports <port>...`,
    /// `probe <id> <proto> <ns> <source|-> <address> <port>`.
    pub fn to_text(&self) -> String {
        let mut s = String::new();
        for n in &self.namespaces {
            let addrs: Vec<String> = n.addresses.iter().map(|a| a.to_string()).collect();
            s.push_str(&format!("ns {} {} {}\n", n.name, n.path.as_deref().unwrap_or("-"), addrs.join(" ")));
        }
        let ports: Vec<String> = self.ports.iter().map(|p| p.to_string()).collect();
        s.push_str(&format!("ports {}\n", ports.join(" ")));
        for p in &self.probes {
            let src = p.src.map(|a| a.to_string()).unwrap_or_else(|| "-".into());
            s.push_str(&format!("probe {} {} {} {} {} {}\n", p.id, p.proto.name(), p.src_ns, src, p.dst, p.port));
        }
        s
    }

    pub fn parse(text: &str) -> Result<Spec, String> {
        let mut spec = Spec::default();
        for line in text.lines() {
            let w: Vec<&str> = line.split_whitespace().collect();
            let bad = || format!("bad line {:?}", line);
            let addr = |s: &str| s.parse::<IpAddr>().map_err(|_| bad());
            match w.first().copied() {
                None => {}
                Some("ns") if w.len() >= 3 => spec.namespaces.push(Namespace {
                    name: w[1].to_string(),
                    path: (w[2] != "-").then(|| w[2].to_string()),
                    addresses: w[3..].iter().map(|a| addr(a)).collect::<Result<_, _>>()?,
                }),
                Some("ports") => spec.ports = w[1..].iter().map(|p| p.parse().map_err(|_| bad())).collect::<Result<_, _>>()?,
                Some("probe") if w.len() == 7 => spec.probes.push(Probe {
                    id: w[1].parse().map_err(|_| bad())?,
                    proto: Proto::read(w[2]).ok_or_else(bad)?,
                    src_ns: w[3].to_string(),
                    src: if w[4] == "-" { None } else { Some(addr(w[4])?) },
                    dst: addr(w[5])?,
                    port: w[6].parse().map_err(|_| bad())?,
                }),
                _ => return Err(bad()),
            }
        }
        Ok(spec)
    }
}

/// What the listeners and the ICMP readers found, by probe number.
#[derive(Default)]
struct Found {
    /// Arrivals: `at <ns> <address> <port> from <peer>`.
    arrivals: Mutex<BTreeMap<u32, Vec<String>>>,
    /// Arrivals without a readable probe number.
    unmatched: Mutex<Vec<String>>,
    /// Answers to echo requests, read by the source namespace's reader.
    echo: Mutex<HashMap<u32, String>>,
    stop: AtomicBool,
}

impl Found {
    fn arrived(&self, id: Option<u32>, what: String) {
        match id {
            Some(id) => self.arrivals.lock().unwrap().entry(id).or_default().push(what),
            None => self.unmatched.lock().unwrap().push(what),
        }
    }
}

fn probe_id(data: &[u8]) -> Option<u32> {
    let rest = data.strip_prefix(b"P")?;
    let digits: Vec<u8> = rest.iter().copied().take_while(|b| b.is_ascii_digit()).collect();
    std::str::from_utf8(&digits).ok()?.parse().ok()
}

fn payload(id: u32) -> Vec<u8> {
    let mut p = format!("P{}\n", id).into_bytes();
    p.resize(32, b'.');
    p
}

/// Run every probe of `spec` and return one line per probe, in the order of
/// the spec, then a line per arrival that matched no probe. Must run
/// inside the namespaces (the firewall's being the current one).
pub fn run(spec: &Spec) -> Result<Vec<String>, String> {
    raise_fd_limit();
    let mut fds: HashMap<String, Arc<OwnedFd>> = HashMap::new();
    for n in &spec.namespaces {
        let path = n.path.clone().unwrap_or_else(|| "/proc/self/ns/net".into());
        let f = std::fs::File::open(&path).map_err(|e| format!("{}: {}", path, e))?;
        fds.insert(n.name.clone(), Arc::new(OwnedFd::from(f)));
    }
    let found = Arc::new(Found::default());
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), String>>();
    let mut listeners = Vec::new();
    for n in &spec.namespaces {
        let (fd, found, n, ports, tx) = (fds[&n.name].clone(), found.clone(), n.clone(), spec.ports.clone(), ready_tx.clone());
        listeners.push(std::thread::spawn(move || {
            if let Err(e) = enter(&fd) {
                let _ = tx.send(Err(format!("setns {}: {}", n.name, e)));
                return;
            }
            listen(&n, &ports, &found, tx);
        }));
    }
    drop(ready_tx);
    for _ in &spec.namespaces {
        ready_rx.recv().map_err(|_| "a listener ended".to_string())??;
    }
    let mut outcomes: BTreeMap<u32, String> = BTreeMap::new();
    for batch in spec.probes.chunks(BATCH) {
        let mut threads = Vec::new();
        for p in batch {
            let fd = fds.get(&p.src_ns).ok_or_else(|| format!("probe {}: no namespace {}", p.id, p.src_ns))?.clone();
            let p = p.clone();
            let t = std::thread::Builder::new()
                .stack_size(256 * 1024)
                .spawn(move || {
                    let outcome = match enter(&fd) {
                        Err(e) => format!("error setns {}", e),
                        Ok(()) => send(&p),
                    };
                    (p.id, outcome)
                })
                .map_err(|e| format!("thread: {}", e))?;
            threads.push(t);
        }
        for t in threads {
            let (id, outcome) = t.join().map_err(|_| "a probe panicked".to_string())?;
            outcomes.insert(id, outcome);
        }
    }
    // late arrivals and echo answers
    std::thread::sleep(Duration::from_millis(300));
    found.stop.store(true, Ordering::Relaxed);
    for l in listeners {
        let _ = l.join();
    }
    let arrivals = found.arrivals.lock().unwrap();
    let echo = found.echo.lock().unwrap();
    let mut lines = Vec::new();
    for p in &spec.probes {
        let mut outcome = outcomes.get(&p.id).cloned().unwrap_or_default();
        if p.proto == Proto::Icmp && outcome == "sent" {
            outcome = match echo.get(&p.id) {
                Some(a) if *a == format!("reply from {}", p.dst) => "reply".into(),
                Some(a) => a.clone(),
                None => "timeout".into(),
            };
        }
        let mut line = format!("{}: {}", p.label(), outcome);
        let mut at = arrivals.get(&p.id).cloned().unwrap_or_default();
        at.sort();
        for a in at {
            line.push_str("; ");
            line.push_str(&a);
        }
        lines.push(line);
    }
    let mut unmatched = found.unmatched.lock().unwrap().clone();
    unmatched.sort();
    lines.extend(unmatched.into_iter().map(|u| format!("unmatched: {}", u)));
    Ok(lines)
}

fn raise_fd_limit() {
    let mut r = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: plain system calls on a local struct
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut r) == 0 {
            r.rlim_cur = r.rlim_max;
            libc::setrlimit(libc::RLIMIT_NOFILE, &r);
        }
    }
}

/// Move the calling thread into the network namespace `fd`.
fn enter(fd: &OwnedFd) -> Result<(), std::io::Error> {
    // SAFETY: setns on a valid descriptor; it changes only this thread
    if unsafe { libc::setns(fd.as_raw_fd(), libc::CLONE_NEWNET) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn last_errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn errno_name(e: i32) -> String {
    match e {
        libc::ECONNREFUSED => "ECONNREFUSED".into(),
        libc::EHOSTUNREACH => "EHOSTUNREACH".into(),
        libc::ENETUNREACH => "ENETUNREACH".into(),
        libc::EACCES => "EACCES".into(),
        libc::EPERM => "EPERM".into(),
        libc::ETIMEDOUT => "ETIMEDOUT".into(),
        libc::EPROTO => "EPROTO".into(),
        libc::EADDRNOTAVAIL => "EADDRNOTAVAIL".into(),
        e => format!("errno {}", e),
    }
}

// ---------------------------------------------------------------- listening

/// Listen in the current namespace: TCP and UDP on every address of `n` and
/// every port, ICMP with a raw socket. Reports on `ready` once listening,
/// then runs until `found.stop`.
fn listen(n: &Namespace, ports: &[u16], found: &Arc<Found>, ready: std::sync::mpsc::Sender<Result<(), String>>) {
    let mut tcp = Vec::new();
    let mut udp = Vec::new();
    for a in &n.addresses {
        for p in ports {
            let sa = SocketAddr::new(*a, *p);
            match (TcpListener::bind(sa), UdpSocket::bind(sa)) {
                (Ok(t), Ok(u)) => {
                    let _ = t.set_nonblocking(true);
                    let _ = u.set_nonblocking(true);
                    tcp.push(t);
                    udp.push(u);
                }
                (Err(e), _) | (_, Err(e)) => {
                    let _ = ready.send(Err(format!("{} listen {}: {}", n.name, sa, e)));
                    return;
                }
            }
        }
    }
    let v6 = n.addresses.first().is_some_and(|a| a.is_ipv6());
    let icmp = match raw_icmp(v6) {
        Ok(fd) => fd,
        Err(e) => {
            let _ = ready.send(Err(format!("{} raw socket: {}", n.name, e)));
            return;
        }
    };
    let _ = ready.send(Ok(()));
    let mut pfds: Vec<libc::pollfd> = Vec::new();
    for t in &tcp {
        pfds.push(libc::pollfd { fd: t.as_raw_fd(), events: libc::POLLIN, revents: 0 });
    }
    for u in &udp {
        pfds.push(libc::pollfd { fd: u.as_raw_fd(), events: libc::POLLIN, revents: 0 });
    }
    pfds.push(libc::pollfd { fd: icmp.as_raw_fd(), events: libc::POLLIN, revents: 0 });
    let mut readers = Vec::new();
    while !found.stop.load(Ordering::Relaxed) {
        // SAFETY: pfds is a valid array of pollfd
        let r = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, 50) };
        if r <= 0 {
            continue;
        }
        for (i, pfd) in pfds.iter().enumerate() {
            if pfd.revents == 0 {
                continue;
            }
            if i < tcp.len() {
                while let Ok((mut s, peer)) = tcp[i].accept() {
                    let (found, ns) = (found.clone(), n.name.clone());
                    readers.push(std::thread::spawn(move || {
                        let local = s.local_addr().ok();
                        let _ = s.set_nonblocking(false);
                        let _ = s.set_read_timeout(Some(Duration::from_secs(1)));
                        let mut buf = [0u8; 64];
                        let mut got = 0;
                        while got < buf.len() {
                            match s.read(&mut buf[got..]) {
                                Ok(0) | Err(_) => break,
                                Ok(k) => {
                                    got += k;
                                    if buf[..got].contains(&b'\n') {
                                        break;
                                    }
                                }
                            }
                        }
                        found.arrived(probe_id(&buf[..got]), arrival(&ns, local, peer.ip()));
                    }));
                }
            } else if i < tcp.len() + udp.len() {
                let u = &udp[i - tcp.len()];
                let mut buf = [0u8; 256];
                while let Ok((k, peer)) = u.recv_from(&mut buf) {
                    let id = probe_id(&buf[..k]);
                    found.arrived(id, arrival(&n.name, u.local_addr().ok(), peer.ip()));
                    if let Some(id) = id {
                        let _ = u.send_to(format!("R{}\n", id).as_bytes(), peer);
                    }
                }
            } else {
                read_icmp(&icmp, v6, &n.name, found);
            }
        }
    }
    for r in readers {
        let _ = r.join();
    }
}

fn arrival(ns: &str, local: Option<SocketAddr>, peer: IpAddr) -> String {
    match local {
        Some(l) => format!("at {} {} {} from {}", ns, l.ip(), l.port(), peer),
        None => format!("at {} ? from {}", ns, peer),
    }
}

fn raw_icmp(v6: bool) -> Result<OwnedFd, std::io::Error> {
    let (dom, proto) = if v6 { (libc::AF_INET6, libc::IPPROTO_ICMPV6) } else { (libc::AF_INET, libc::IPPROTO_ICMP) };
    // SAFETY: socket(2); the descriptor is owned at once
    let fd = unsafe { libc::socket(dom, libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, proto) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fd is a new descriptor
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    if v6 {
        set_int(fd.as_raw_fd(), libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1);
    }
    Ok(fd)
}

fn set_int(fd: RawFd, level: libc::c_int, name: libc::c_int, v: libc::c_int) {
    // SAFETY: setsockopt with a c_int value
    unsafe {
        libc::setsockopt(fd, level, name, &v as *const _ as *const libc::c_void, std::mem::size_of::<libc::c_int>() as libc::socklen_t);
    }
}

/// Read every ICMP message waiting on the namespace's raw socket: echo
/// requests are arrivals; echo replies and errors about an echo request
/// are the answers to a probe sent from this namespace.
fn read_icmp(fd: &OwnedFd, v6: bool, ns: &str, found: &Found) {
    loop {
        let mut buf = [0u8; 2048];
        let mut ctl = [0u8; 256];
        let mut name: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut iov = libc::iovec { iov_base: buf.as_mut_ptr() as *mut libc::c_void, iov_len: buf.len() };
        // SAFETY: msghdr is plain data
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = &mut name as *mut _ as *mut libc::c_void;
        msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ctl.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = ctl.len() as _;
        // SAFETY: msg points at live buffers
        let k = unsafe { libc::recvmsg(fd.as_raw_fd(), &mut msg, 0) };
        if k <= 0 {
            return;
        }
        let data = &buf[..k as usize];
        let (src, dst, icmp) = if v6 {
            let src = sockaddr_ip(&name);
            let dst = pktinfo6(&msg);
            (src, dst, data)
        } else {
            if data.len() < 20 {
                continue;
            }
            let ihl = ((data[0] & 0x0f) as usize) * 4;
            let src = IpAddr::from([data[12], data[13], data[14], data[15]]);
            let dst = IpAddr::from([data[16], data[17], data[18], data[19]]);
            if data.len() < ihl + 8 {
                continue;
            }
            (Some(src), Some(dst), &data[ihl..])
        };
        let (Some(src), Some(dst)) = (src, dst) else { continue };
        if icmp.len() < 8 {
            continue;
        }
        let (ty, code) = (icmp[0], icmp[1]);
        let (request, reply) = if v6 { (128, 129) } else { (8, 0) };
        if ty == request {
            found.arrived(probe_id(&icmp[8..]), format!("at {} {} 0 from {}", ns, dst, src));
        } else if ty == reply {
            if let Some(id) = probe_id(&icmp[8..]) {
                found.echo.lock().unwrap().entry(id).or_insert_with(|| format!("reply from {}", src));
            }
        } else if let Some(id) = inner_echo_id(&icmp[8..], v6) {
            found.echo.lock().unwrap().entry(id).or_insert_with(|| format!("icmp {}/{} from {}", ty, code, src));
        }
    }
}

/// The probe number of the echo request quoted in an ICMP error (after the
/// error's own 8 bytes).
fn inner_echo_id(quoted: &[u8], v6: bool) -> Option<u32> {
    if v6 {
        // the IPv6 header, next header ICMPv6, then the echo request
        if quoted.len() < 48 || quoted[6] != 58 || quoted[40] != 128 {
            return None;
        }
        probe_id(&quoted[48..])
    } else {
        let ihl = ((*quoted.first()? & 0x0f) as usize) * 4;
        if quoted.len() < ihl + 8 || quoted[9] != 1 || quoted[ihl] != 8 {
            return None;
        }
        probe_id(&quoted[ihl + 8..])
    }
}

fn sockaddr_ip(s: &libc::sockaddr_storage) -> Option<IpAddr> {
    match s.ss_family as libc::c_int {
        libc::AF_INET => {
            // SAFETY: the family says it is a sockaddr_in
            let a = unsafe { &*(s as *const _ as *const libc::sockaddr_in) };
            Some(IpAddr::from(u32::from_be(a.sin_addr.s_addr).to_be_bytes()))
        }
        libc::AF_INET6 => {
            // SAFETY: the family says it is a sockaddr_in6
            let a = unsafe { &*(s as *const _ as *const libc::sockaddr_in6) };
            Some(IpAddr::from(a.sin6_addr.s6_addr))
        }
        _ => None,
    }
}

/// The destination address of a received IPv6 datagram (IPV6_PKTINFO).
fn pktinfo6(msg: &libc::msghdr) -> Option<IpAddr> {
    // SAFETY: walking the control messages the kernel wrote into msg
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(msg);
        while !c.is_null() {
            if (*c).cmsg_level == libc::IPPROTO_IPV6 && (*c).cmsg_type == libc::IPV6_PKTINFO {
                let info = std::ptr::read_unaligned(libc::CMSG_DATA(c) as *const libc::in6_pktinfo);
                return Some(IpAddr::from(info.ipi6_addr.s6_addr));
            }
            c = libc::CMSG_NXTHDR(msg, c);
        }
    }
    None
}

// ---------------------------------------------------------------- sending

fn sockaddr(a: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: sockaddr_storage is plain data
    let mut s: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let len = match a {
        SocketAddr::V4(v4) => {
            // SAFETY: sockaddr_storage is large enough for a sockaddr_in
            let sin = unsafe { &mut *(&mut s as *mut _ as *mut libc::sockaddr_in) };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = v4.port().to_be();
            sin.sin_addr = libc::in_addr { s_addr: u32::from(*v4.ip()).to_be() };
            std::mem::size_of::<libc::sockaddr_in>()
        }
        SocketAddr::V6(v6) => {
            // SAFETY: sockaddr_storage is large enough for a sockaddr_in6
            let sin6 = unsafe { &mut *(&mut s as *mut _ as *mut libc::sockaddr_in6) };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = v6.port().to_be();
            sin6.sin6_addr = libc::in6_addr { s6_addr: v6.ip().octets() };
            std::mem::size_of::<libc::sockaddr_in6>()
        }
    };
    (s, len as libc::socklen_t)
}

/// A new socket of the probe's family, bound to its source address.
fn probe_socket(p: &Probe, ty: libc::c_int, proto: libc::c_int) -> Result<OwnedFd, String> {
    let dom = if p.dst.is_ipv6() { libc::AF_INET6 } else { libc::AF_INET };
    // SAFETY: socket(2); the descriptor is owned at once
    let fd = unsafe { libc::socket(dom, ty | libc::SOCK_CLOEXEC, proto) };
    if fd < 0 {
        return Err(format!("error socket {}", errno_name(last_errno())));
    }
    // SAFETY: fd is a new descriptor
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    if let Some(src) = p.src {
        let (sa, len) = sockaddr(SocketAddr::new(src, 0));
        // SAFETY: sa is a valid address of length len
        if unsafe { libc::bind(fd.as_raw_fd(), &sa as *const _ as *const libc::sockaddr, len) } != 0 {
            return Err(format!("error bind {}", errno_name(last_errno())));
        }
    }
    if ty != libc::SOCK_RAW {
        let (level, name) = if p.dst.is_ipv6() { (libc::IPPROTO_IPV6, libc::IPV6_RECVERR) } else { (libc::IPPROTO_IP, libc::IP_RECVERR) };
        set_int(fd.as_raw_fd(), level, name, 1);
    }
    Ok(fd)
}

/// Send one probe from the current namespace. TCP and UDP probes return
/// their outcome; an ICMP probe returns `sent` (the answer is read by the
/// namespace's listener).
fn send(p: &Probe) -> String {
    let r = match p.proto {
        Proto::Tcp => send_tcp(p),
        Proto::Udp => send_udp(p),
        Proto::Icmp => send_echo(p),
    };
    r.unwrap_or_else(|e| e)
}

fn send_tcp(p: &Probe) -> Result<String, String> {
    let fd = probe_socket(p, libc::SOCK_STREAM | libc::SOCK_NONBLOCK, 0)?;
    let (sa, len) = sockaddr(SocketAddr::new(p.dst, p.port));
    // SAFETY: sa is a valid address of length len
    let r = unsafe { libc::connect(fd.as_raw_fd(), &sa as *const _ as *const libc::sockaddr, len) };
    if r != 0 && last_errno() != libc::EINPROGRESS {
        return Ok(failed(&fd, last_errno(), true));
    }
    let mut pfd = libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLOUT, revents: 0 };
    // SAFETY: one valid pollfd
    let n = unsafe { libc::poll(&mut pfd, 1, WAIT.as_millis() as libc::c_int) };
    if n == 0 {
        return Ok("timeout".into());
    }
    let mut err: libc::c_int = 0;
    let mut elen = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: SO_ERROR into a c_int
    unsafe { libc::getsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_ERROR, &mut err as *mut _ as *mut libc::c_void, &mut elen) };
    if err != 0 {
        return Ok(failed(&fd, err, true));
    }
    let mut s = std::net::TcpStream::from(fd);
    let _ = s.set_nonblocking(false);
    let _ = s.write_all(&payload(p.id));
    // wait until the listener has read the probe number and closed
    let _ = s.set_read_timeout(Some(WAIT));
    let mut b = [0u8; 8];
    let _ = s.read(&mut b);
    Ok("open".into())
}

fn send_udp(p: &Probe) -> Result<String, String> {
    let fd = probe_socket(p, libc::SOCK_DGRAM, 0)?;
    let (sa, len) = sockaddr(SocketAddr::new(p.dst, p.port));
    // SAFETY: sa is a valid address of length len
    if unsafe { libc::connect(fd.as_raw_fd(), &sa as *const _ as *const libc::sockaddr, len) } != 0 {
        return Ok(failed(&fd, last_errno(), false));
    }
    let u = UdpSocket::from(fd);
    if let Err(e) = u.send(&payload(p.id)) {
        return Ok(failed_udp(&u, e));
    }
    let _ = u.set_read_timeout(Some(WAIT));
    let mut b = [0u8; 64];
    match u.recv(&mut b) {
        Ok(k) if b[..k].starts_with(format!("R{}\n", p.id).as_bytes()) => Ok("reply".into()),
        Ok(_) => Ok("reply (other data)".into()),
        Err(e) => Ok(failed_udp(&u, e)),
    }
}

fn failed_udp(u: &UdpSocket, e: std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => "timeout".into(),
        _ => failed_fd(u.as_raw_fd(), e.raw_os_error().unwrap_or(0), false),
    }
}

fn failed(fd: &OwnedFd, errno: i32, tcp: bool) -> String {
    failed_fd(fd.as_raw_fd(), errno, tcp)
}

/// The outcome of a socket error: the ICMP error behind it, if the error
/// queue has one, else a reset (TCP refused) or the errno.
fn failed_fd(fd: RawFd, errno: i32, tcp: bool) -> String {
    if let Some(icmp) = error_queue(fd) {
        return icmp;
    }
    match errno {
        libc::ECONNREFUSED if tcp => "reset".into(),
        libc::ETIMEDOUT | libc::EAGAIN => "timeout".into(),
        libc::EPERM => "dropped".into(),
        e => format!("error {}", errno_name(e)),
    }
}

/// The ICMP error queued on a socket (IP_RECVERR): `icmp <type>/<code> from <address>`.
fn error_queue(fd: RawFd) -> Option<String> {
    let mut buf = [0u8; 512];
    let mut ctl = [0u8; 512];
    let mut iov = libc::iovec { iov_base: buf.as_mut_ptr() as *mut libc::c_void, iov_len: buf.len() };
    // SAFETY: msghdr is plain data
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctl.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = ctl.len() as _;
    // SAFETY: msg points at live buffers
    if unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_ERRQUEUE | libc::MSG_DONTWAIT) } < 0 {
        return None;
    }
    // SAFETY: walking the control messages the kernel wrote into msg
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(&msg);
        while !c.is_null() {
            let lvl = (*c).cmsg_level;
            let ty = (*c).cmsg_type;
            if (lvl == libc::IPPROTO_IP && ty == libc::IP_RECVERR) || (lvl == libc::IPPROTO_IPV6 && ty == libc::IPV6_RECVERR) {
                let data = libc::CMSG_DATA(c);
                let ee = std::ptr::read_unaligned(data as *const libc::sock_extended_err);
                let off = data.add(std::mem::size_of::<libc::sock_extended_err>());
                let mut st: libc::sockaddr_storage = std::mem::zeroed();
                std::ptr::copy_nonoverlapping(off, &mut st as *mut _ as *mut u8, std::mem::size_of::<libc::sockaddr_in6>());
                let from = sockaddr_ip(&st).map(|a| a.to_string()).unwrap_or_else(|| "?".into());
                return Some(match ee.ee_origin {
                    libc::SO_EE_ORIGIN_ICMP | libc::SO_EE_ORIGIN_ICMP6 => format!("icmp {}/{} from {}", ee.ee_type, ee.ee_code, from),
                    o => format!("error {} (origin {})", errno_name(ee.ee_errno as i32), o),
                });
            }
            c = libc::CMSG_NXTHDR(&msg, c);
        }
    }
    None
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for ch in data.chunks(2) {
        let w = if ch.len() == 2 { u16::from_be_bytes([ch[0], ch[1]]) } else { u16::from_be_bytes([ch[0], 0]) };
        sum += w as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// An echo request with the probe number as identifier and in the data.
fn send_echo(p: &Probe) -> Result<String, String> {
    let v6 = p.dst.is_ipv6();
    let proto = if v6 { libc::IPPROTO_ICMPV6 } else { libc::IPPROTO_ICMP };
    let fd = probe_socket(p, libc::SOCK_RAW, proto)?;
    let mut pkt = vec![if v6 { 128 } else { 8 }, 0, 0, 0];
    pkt.extend_from_slice(&(p.id as u16).to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&payload(p.id));
    if !v6 {
        // the kernel computes the ICMPv6 checksum, not the ICMP one
        let c = checksum(&pkt);
        pkt[2..4].copy_from_slice(&c.to_be_bytes());
    }
    let (sa, len) = sockaddr(SocketAddr::new(p.dst, 0));
    let start = Instant::now();
    // SAFETY: pkt and sa are valid for their lengths
    let r = unsafe { libc::sendto(fd.as_raw_fd(), pkt.as_ptr() as *const libc::c_void, pkt.len(), 0, &sa as *const _ as *const libc::sockaddr, len) };
    if r < 0 {
        return Ok(match last_errno() {
            libc::EPERM => "dropped".into(),
            e => format!("error {}", errno_name(e)),
        });
    }
    drop(fd);
    // as long as a TCP or UDP probe, so that a batch ends together
    std::thread::sleep(WAIT.saturating_sub(start.elapsed()));
    Ok("sent".into())
}
