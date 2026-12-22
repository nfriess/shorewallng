// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Reading the traffic-shaping files into `TcState` (Perl: Tc.pm). Nothing
//! here writes script text; `emit.rs` does that from the data left here.

use std::collections::{BTreeMap, BTreeSet};

use super::*;
use crate::chains::{ChainId, Jump, Match, Table, To};
use crate::config::capabilities::Cap;
use crate::config::columns::{given_owned, split_line, split_list, split_list1, SplitOpts};
use crate::config::values::TcEnabled;
use crate::ruleset::RuleBuilder;
use crate::diag::{ErrorKind, Result};
use crate::domatch::{in_hex, numeric_value};
use crate::ipaddrs::{IpCtx, Net};
use crate::proto::PortSpec;
use crate::providers::perl_num;

/// One tcclasses entry while `validate_tc_class` works through it: the
/// columns, and what each step works out for the next.
struct TcClassEntry {
    /// The MARK column; the priority after `:` is removed by `tc_class_mark`.
    mark: Option<String>,
    rate: Option<String>,
    ceil: String,
    prio: Option<String>,
    options: Option<String>,
    device: String,
    /// 0 until the MARK gives it, when only the INTERFACE is given.
    classnumber: u64,
    parentclass: u64,
    /// The `occurs` option (1 without it).
    occurs: u64,
    /// The device as it was when the entry was read.
    devref: TcDevice,
    /// The device's OUT-BANDWIDTH in kbit.
    full: f64,
    /// The limits of RATE and CEIL (the device's, or the parent class's)
    /// and their names for messages.
    ratemax: f64,
    ceilmax: f64,
    ratename: &'static str,
    ceilname: &'static str,
    /// PRIORITY as a number (0 if it is not one).
    prio_n: u64,
    /// The device's classes before this entry.
    classes: BTreeMap<u32, TcClass>,
    /// The mark value.
    markval: Option<u64>,
    markprio: Option<u64>,
    /// For a sub-class: the parent's guaranteed rate and its RATE.
    parent_guarantee: Option<(f64, f64)>,
}

/// The columns of a tcfilters entry for one protocol (`None`: omitted or
/// `-`), and the entry's text for messages.
struct TcFilterCols<'a> {
    devclass: &'a str,
    source: Option<&'a str>,
    dest: Option<&'a str>,
    proto: Option<&'a str>,
    portlist: Option<&'a str>,
    sportlist: Option<&'a str>,
    tos: Option<&'a str>,
    length: Option<&'a str>,
    priority: Option<&'a str>,
    text: &'a str,
}

/// The columns of a tcpri entry for one protocol (`None`: omitted or
/// `-`), and the file's format.
struct TcPriCols<'a> {
    band: &'a str,
    proto: Option<&'a str>,
    dports: Option<&'a str>,
    sports: Option<&'a str>,
    address: Option<&'a str>,
    interface: Option<&'a str>,
    helper: Option<&'a str>,
    format: u32,
}

/// A port-list column (DEST PORT, SOURCE PORT): an empty list (`dport=""`)
/// is an omitted column, so it adds no port match.
fn given_list(column: Option<&str>) -> Option<&str> {
    column.filter(|c| !c.is_empty())
}

impl RuleBuilder<'_> {
    fn tc_err(&self, msg: impl Into<String>) -> crate::diag::Error {
        self.err(ErrorKind::InvalidValue, msg)
    }

    fn rate_kbit(&self, rate: &str) -> Result<f64> {
        rate_to_kbit(rate).map_err(|m| self.tc_err(m))
    }

    fn physical_of(&self, name: &str) -> String {
        self.cx.zones.known_interface(name).map(|i| i.physical).unwrap_or_else(|| name.to_string())
    }

    /// The columns of a tc file entry (`None`: omitted or `-`).
    fn tc_split<const N: usize>(&mut self, text: &str, desc: &str, cols: &[&str; N]) -> Result<[Option<String>; N]> {
        let mut sp = split_line(text, desc, cols, &SplitOpts::default())?;
        for w in &sp.warnings {
            self.warn(w);
        }
        Ok(sp.take())
    }

    fn tc_split_list(&self, list: &str, kind: &str) -> Result<Vec<String>> {
        if list.is_empty() {
            return Ok(Vec::new());
        }
        split_list(list, kind)
    }

    /// A list column (PROTO): an omitted column is one omitted element, an
    /// empty one no element; `-` elements are omitted.
    fn tc_column_list(&self, column: Option<&str>, kind: &str) -> Result<Vec<Option<String>>> {
        match column {
            None => Ok(vec![None]),
            Some(c) => Ok(self.tc_split_list(c, kind)?.into_iter().map(given_owned).collect()),
        }
    }

    /// Read the tc files into `self.tc`; returns the devices with traffic
    /// shaping.
    // Perl: Tc.pm::process_tc
    pub fn process_tc(&mut self) -> Result<BTreeSet<String>> {
        let tc = self.cx.cfg.conf.tc_enabled.value;
        if matches!(tc, TcEnabled::Internal | TcEnabled::Shared) {
            self.process_traffic_shaping()?;
        } else if tc == TcEnabled::Simple {
            self.process_tcinterfaces()?;
        }
        if tc == TcEnabled::Shared {
            return Ok(BTreeSet::new());
        }
        Ok(self.tc.devices.keys().cloned().collect())
    }

    // Perl: Tc.pm::process_in_bandwidth
    fn process_in_bandwidth(&self, in_rate: Option<&str>) -> Result<Option<InBandwidth>> {
        let Some(in_rate) = in_rate.filter(|r| *r != "0") else {
            return Ok(None);
        };
        let mut r = InBandwidth { rate: 0.0, burst: "10kb".into(), avrate: 0.0, interval: "250ms".into(), decay: "4sec".into() };
        let in_band = in_rate;
        if let Some(mut rate) = in_rate.strip_prefix('~') {
            self.require_capability(Cap::BasicFilter, "An estimated policing filter", true)?;
            if rate.contains(':') {
                let mut it = rate.splitn(3, ':');
                let (a, b, c) = (it.next().unwrap_or(""), it.next(), it.next());
                let (Some(interval), Some(decay)) = (b.filter(|s| !s.is_empty()), c.filter(|s| !s.is_empty())) else {
                    return Err(self.tc_err(format!("Invalid IN-BANDWIDTH ({})", in_band)));
                };
                rate = a;
                if !static_re!(r"^(?:(?:250|500)ms|(?:1|2|4|8)sec)$").is_match(interval) {
                    return Err(self.tc_err(format!("Invalid Interval ({})", interval)));
                }
                if !static_re!(r"^(?:500ms|(?:1|2|4|8|16|32|64)sec)$").is_match(decay) {
                    return Err(self.tc_err(format!("Invalid Decay ({})", decay)));
                }
                if decay.contains("ms") {
                    if interval != "250ms" {
                        return Err(self.tc_err("Decay must be at least twice the interval"));
                    }
                } else if !interval.contains("ms") {
                    let i: u32 = interval.trim_end_matches("sec").parse().unwrap_or(0);
                    let d: u32 = decay.trim_end_matches("sec").parse().unwrap_or(0);
                    if d <= i {
                        return Err(self.tc_err("Decay must be at least twice the interval"));
                    }
                }
                r.interval = interval.to_string();
                r.decay = decay.to_string();
            }
            r.avrate = self.rate_kbit(rate)?;
            r.rate = 0.0;
        } else {
            let mut band = in_band;
            if let Some((b, burst)) = in_band.split_once(':') {
                if !static_re!(r"^\d+(k|kb|m|mb|g|gb|gbit|mbit|kbit|b)?$").is_match(burst) {
                    return Err(self.tc_err(format!("Invalid burst ({})", burst)));
                }
                band = b;
                r.burst = burst.to_string();
            }
            r.rate = self.rate_kbit(band)?;
        }
        Ok(Some(r))
    }

    // Perl: Tc.pm::process_flow
    fn process_flow(&self, flow: &str) -> Result<String> {
        for k in flow.split(',') {
            if !FLOW_KEYS.contains(&k) {
                return Err(self.tc_err(format!("Invalid flow key ({})", k)));
            }
        }
        Ok(flow.to_string())
    }

    // Perl: Tc.pm::process_tcinterfaces
    fn process_tcinterfaces(&mut self) -> Result<()> {
        if self.open_file("tcinterfaces", 1, false, false, 1)? {
            let mut first = true;
            while let Some(l) = self.read(crate::config::reader::ReadOpts::NORMAL_READ)? {
                if first {
                    first = false;
                    self.cx.diag.progress2(&format!("Compiling {}...", self.cx.cfg.config_path.find_file("tcinterfaces").display()));
                }
                self.process_simple_device(&l.text)?;
            }
            self.cx.location = None;
        }
        Ok(())
    }

    // Perl: Tc.pm::process_simple_device
    fn process_simple_device(&mut self, text: &str) -> Result<()> {
        let [device, type_, in_rate, out_part] = self.tc_split(text, "tcinterfaces", &["interface", "type", "in_bandwidth", "out_bandwidth"])?;
        let Some(device) = device else {
            return Err(self.err(ErrorKind::Missing, "INTERFACE must be specified"));
        };
        if self.tc.devices.contains_key(&device) {
            return Err(self.tc_err(format!("Duplicate INTERFACE ({})", device)));
        }
        if device.contains([':', '+']) {
            return Err(self.tc_err(format!("Invalid INTERFACE name ({})", device)));
        }
        self.check_interface_name(&device)?;
        self.tc.devnum += 1;
        let devnum = self.tc.devnum;
        self.tc.devices.insert(device.clone(), TcDevice { number: devnum, name: device.clone(), ..Default::default() });
        if self.cx.zones.known_interface(&device).is_none() {
            return Err(self.err(ErrorKind::Undefined, format!("Unknown interface( {} )", device)));
        }
        let physical = self.physical_of(&device);
        let var = self.cx.var_bases.var_base(&physical);
        self.tc.devlist.push(device.clone());
        let flow_type = match type_ {
            Some(t) => Some(match t.to_ascii_lowercase().as_str() {
                "external" => "nfct-src".to_string(),
                "internal" => "dst".to_string(),
                _ => return Err(self.tc_err(format!("Invalid TYPE ({})", t))),
            }),
            None => None,
        };
        let in_bandwidth = self.process_in_bandwidth(in_rate.as_deref())?;
        let basic_filter = if in_bandwidth.is_some() { self.cx.cfg.caps.have(Cap::BasicFilter) } else { false };
        let priomap = self.cx.cfg.conf.tc_priomap.clone();
        let mut tbf = None;
        if let Some(out_part) = out_part {
            let parts: Vec<&str> = out_part.split(':').collect();
            // Perl: split ':' drops trailing empty fields
            let mut n = parts.len();
            while n > 0 && parts[n - 1].is_empty() {
                n -= 1;
            }
            let parts = &parts[..n];
            let get = |i: usize| parts.get(i).copied();
            let (out_bandwidth, burst, latency, peak, minburst) = (get(0).unwrap_or(""), get(1), get(2), get(3), get(4));
            // Perl: fields after the fifth are ignored, so a ':' never reaches MINBURST
            if out_bandwidth.is_empty() {
                return Err(self.tc_err(format!("Invalid Out-BANDWIDTH ({})", out_part)));
            }
            let rate = self.rate_kbit(out_bandwidth)?;
            let size = static_re!(r"^\d+(?:\.\d+)?(k|kb|m|mb|g|gb|gbit|mbit|kbit|b)?$");
            let burst = match burst.filter(|s| !s.is_empty()) {
                Some(b) if !size.is_match(b) => return Err(self.tc_err(format!("Invalid burst ({})", b))),
                Some(b) => b.to_string(),
                None => "10kb".to_string(),
            };
            let latency = match latency.filter(|s| !s.is_empty()) {
                Some(l) if !static_re!(r"^\d+(?:\.\d+)?(s|sec|secs|ms|msec|msecs|us|usec|usecs)?$").is_match(l) => return Err(self.tc_err(format!("Invalid latency ({})", l))),
                Some(l) => l.to_string(),
                None => "200ms".to_string(),
            };
            let peak = peak.filter(|s| !s.is_empty());
            if let Some(p) = peak.filter(|p| !size.is_match(p)) {
                return Err(self.tc_err(format!("Invalid peak ({})", p)));
            }
            let minburst = minburst.filter(|s| !s.is_empty());
            if let Some(m) = minburst.filter(|m| !size.is_match(m)) {
                return Err(self.tc_err(format!("Invalid minburst ({})", m)));
            }
            tbf = Some(Tbf { rate, burst, latency, peak: peak.map(str::to_string), minburst: minburst.map(str::to_string) });
        }
        let flow = self.cx.cfg.caps.have(Cap::FlowFilter);
        let flow_keys = flow_type.filter(|_| flow);
        self.tc.script.functions.push(TcFunction::Simple(SimpleDevice { physical, var, number: devnum, in_bandwidth, basic_filter, tbf, priomap, flow_keys }));
        self.cx.diag.progress(&format!("  Simple tcdevice \"{}\" Compiled.", text));
        Ok(())
    }

    // Perl: Tc.pm::validate_tc_device
    fn validate_tc_device(&mut self, text: &str) -> Result<()> {
        let [device, inband, outband, options, redirected] = self.tc_split(text, "tcdevices", &["interface", "in_bandwidth", "out_bandwidth", "options", "redirect"])?;
        let Some(mut device) = device else {
            return Err(self.err(ErrorKind::Missing, "INTERFACE must be specified"));
        };
        let Some(outband) = outband else {
            return Err(self.tc_err("Invalid tcdevices entry"));
        };
        let devnumber: u32;
        if device.contains(':') {
            let mut it = device.splitn(3, ':');
            let number = it.next().unwrap_or("").to_string();
            let dev = it.next().unwrap_or("").to_string();
            if let Some(rest) = it.next() {
                return Err(self.tc_err(format!("Invalid NUMBER:INTERFACE ({}:{}:{})", dev, number, rest)));
            }
            let number = normalize_hex(&number);
            let n = hex_value(&number).filter(|n| *n != 0 && *n < 256);
            let Some(n) = n else {
                return Err(self.tc_err(format!("Invalid device NUMBER ({})", number)));
            };
            if self.tc.devnums.get(n as usize).is_some_and(|d| d.is_some()) {
                return Err(self.tc_err(format!("Duplicate interface number ({})", number)));
            }
            devnumber = n as u32;
            device = dev;
        } else {
            loop {
                self.tc.devnum += 1;
                if !self.tc.devnums.get(self.tc.devnum as usize).is_some_and(|d| d.is_some()) {
                    break;
                }
            }
            devnumber = self.tc.devnum;
            if devnumber > 255 {
                return Err(self.tc_err("Attempting to assign a device number > 255"));
            }
        }
        if self.tc.devnums.len() <= devnumber as usize {
            self.tc.devnums.resize(devnumber as usize + 1, None);
        }
        self.tc.devnums[devnumber as usize] = Some(device.clone());
        if self.tc.devices.contains_key(&device) {
            return Err(self.tc_err(format!("Duplicate INTERFACE ({})", device)));
        }
        if device.contains([':', '+']) {
            return Err(self.tc_err(format!("Invalid INTERFACE name ({})", device)));
        }
        self.check_interface_name(&device)?;
        let mut d = TcDevice { qdisc: "htb".into(), ..Default::default() };
        if let Some(options) = options {
            for option in split_list1(&options, "option", false)? {
                let num_opt = |name: &str, v: &str| -> Result<u64> { numeric_value(v).ok_or_else(|| self.tc_err(format!("Invalid {} ({})", name, v))) };
                if option == "classify" {
                    d.classify = true;
                } else if let Some(f) = option.strip_prefix("flow=") {
                    if d.pfifo {
                        return Err(self.tc_err("The 'flow' option is not allowed with 'pfifo'"));
                    }
                    d.flow = self.process_flow(f)?;
                } else if option == "pfifo" {
                    if !d.flow.is_empty() {
                        return Err(self.tc_err("The 'pfifo'' option is not allowed with 'flow='"));
                    }
                    d.pfifo = true;
                } else if option == "hfsc" {
                    d.qdisc = "hfsc".into();
                } else if option == "htb" {
                    d.qdisc = "htb".into();
                } else if let Some(c) = static_re!(r"^linklayer=([a-z]+)$").captures(&option) {
                    d.linklayer = c[1].to_string();
                    if !["ethernet", "atm", "adsl"].contains(&d.linklayer.as_str()) {
                        return Err(self.tc_err(format!("Invalid linklayer ({})", d.linklayer)));
                    }
                } else if let Some(v) = option.strip_prefix("overhead=").filter(|v| !v.is_empty()) {
                    d.overhead = num_opt("overhead", v)?;
                    if d.linklayer.is_empty() {
                        return Err(self.tc_err("'overhead' requires 'linklayer'"));
                    }
                } else if let Some(v) = option.strip_prefix("mtu=").filter(|v| !v.is_empty()) {
                    d.mtu = num_opt("mtu", v)?;
                    if d.linklayer.is_empty() {
                        return Err(self.tc_err("'mtu' requires 'linklayer'"));
                    }
                } else if let Some(v) = option.strip_prefix("mpu=").filter(|v| !v.is_empty()) {
                    d.mpu = num_opt("mpu", v)?;
                    if d.linklayer.is_empty() {
                        return Err(self.tc_err("'mpu' requires 'linklayer'"));
                    }
                } else if let Some(v) = option.strip_prefix("tsize=").filter(|v| !v.is_empty()) {
                    d.tsize = num_opt("tsize", v)?;
                    if d.linklayer.is_empty() {
                        return Err(self.tc_err("'tsize' requires 'linklayer'"));
                    }
                } else if option == "connmark" {
                    self.require_capability(Cap::ConnmarkAction, "The 'connmark' option", true)?;
                    d.connmark = true;
                } else {
                    return Err(self.tc_err(format!("Unknown device option ({})", option)));
                }
            }
        }
        let redirected = match redirected {
            Some(r) => self.tc_split_list(&r, "device")?,
            None => Vec::new(),
        };
        if !redirected.is_empty() {
            if inband.as_deref().is_some_and(truthy) {
                return Err(self.tc_err("IFB devices may not have IN-BANDWIDTH"));
            }
            if !d.connmark {
                d.classify = true;
            }
            for r in &redirected {
                if r.contains([':', '+']) {
                    return Err(self.tc_err(format!("Invalid device name ({})", r)));
                }
                let Some(rd) = self.tc.devices.get(r) else {
                    return Err(self.tc_err(format!("REDIRECTED device ({}) has not been defined in this file", r)));
                };
                if rd.in_bandwidth.is_some() {
                    return Err(self.tc_err("IN-BANDWIDTH must be zero for REDIRECTED devices"));
                }
            }
        } else if d.connmark {
            return Err(self.tc_err("Option connmark can only be used when setting up a IFB device"));
        }
        d.in_bandwidth = self.process_in_bandwidth(inband.as_deref())?;
        d.out_bandwidth = format!("{}kbit", perl_num(self.rate_kbit(&outband)?));
        d.number = devnumber;
        d.tablenumber = 1;
        d.redirected = redirected;
        d.nextclass = 2;
        d.name = device.clone();
        d.physical = self.physical_of(&device);
        self.tc.devices.insert(device.clone(), d);
        self.tc.devlist.push(device.clone());
        self.tc.classes.insert(device, BTreeMap::new());
        self.cx.diag.progress(&format!("  Tcdevice \"{}\" Compiled.", text));
        Ok(())
    }

    // Perl: Tc.pm::convert_rate
    fn convert_rate(&self, full: f64, rate: &str, column: &str, max: &str) -> Result<f64> {
        let r = if static_re!(r"\bfull\b").is_match(rate) {
            let expr = static_re!(r"\bfull\b").replace_all(rate, perl_num(full).as_str()).to_string();
            if !static_re!(r"^[0-9*/+()-]*$").is_match(&expr) {
                return Err(self.tc_err(format!("Invalid {} ({})", column, rate)));
            }
            eval_int(&expr).ok_or_else(|| self.tc_err(format!("Invalid {} ({})", column, rate)))?
        } else {
            self.rate_kbit(rate)?
        };
        if r == 0.0 {
            return Err(self.tc_err(format!("{} may not be zero", column)));
        }
        if r > full {
            return Err(self.tc_err(format!("{} ({}) exceeds {} ({}kbit)", column, rate, max, perl_num(full))));
        }
        Ok(r)
    }

    // Perl: Tc.pm::dev_by_number
    fn dev_by_number(&self, dev: &str) -> Result<String> {
        if !dev.is_empty() && dev.bytes().all(|c| c.is_ascii_digit()) {
            let n: usize = dev.parse().unwrap_or(usize::MAX);
            match self.tc.devnums.get(n).cloned().flatten() {
                Some(d) => Ok(d),
                None => Err(self.err(ErrorKind::Undefined, format!("Undefined INTERFACE number ({})", dev))),
            }
        } else if self.tc.devices.contains_key(dev) {
            Ok(dev.to_string())
        } else {
            Err(self.err(ErrorKind::Undefined, format!("Unknown INTERFACE ({})", dev)))
        }
    }

    // Perl: Tc.pm::validate_filter_priority
    fn validate_filter_priority(&self, priority: &str, kind: &str) -> Result<u64> {
        numeric_value(priority).filter(|p| *p > 0 && *p <= 65535).ok_or_else(|| self.tc_err(format!("Invalid {} priority ({})", kind, priority)))
    }

    // Perl: Tc.pm::validate_tc_class
    fn validate_tc_class(&mut self, text: &str) -> Result<()> {
        let [devclass, mark, rate, ceil, prio, options] = self.tc_split(text, "tcclasses file", &["interface", "mark", "rate", "ceil", "prio", "options"])?;
        let Some(devclass) = devclass else {
            return Err(self.err(ErrorKind::Missing, "INTERFACE must be specified"));
        };
        let Some(ceil) = ceil else {
            return Err(self.err(ErrorKind::Missing, "CEIL must be specified"));
        };
        let (device, classnumber, parentclass) = self.tc_class_number(&devclass)?;
        let devref = self.tc.devices[&device].clone();
        let full = self.rate_kbit(&devref.out_bandwidth)?;
        let prio_v = prio.as_deref().and_then(numeric_value);
        if devref.qdisc == "htb" && prio_v.is_none() {
            return Err(self.tc_err(format!("Invalid PRIO ({})", prio.as_deref().unwrap_or("-"))));
        }
        let prio_n = prio_v.unwrap_or(0);
        let classes = self.tc.classes.entry(device.clone()).or_default().clone();
        let mut w = TcClassEntry {
            mark,
            rate,
            ceil,
            prio,
            options,
            device,
            classnumber,
            parentclass,
            occurs: 1,
            devref,
            full,
            ratemax: full,
            ceilmax: full,
            ratename: "OUT-BANDWIDTH",
            ceilname: "OUT-BANDWIDTH",
            prio_n,
            classes,
            markval: None,
            markprio: None,
            parent_guarantee: None,
        };
        self.tc_class_mark(&mut w)?;
        self.tc_class_parent(&mut w)?;
        let mut tcref = self.tc_class_rates(&mut w)?;
        self.tc_class_options(&mut w, &mut tcref)?;
        self.add_tc_class(w, tcref, text)
    }

    /// The INTERFACE[:CLASS] column of a tcclasses entry: (device, class
    /// number, parent class). The class number is 0 when only the
    /// INTERFACE is given.
    fn tc_class_number(&self, devclass: &str) -> Result<(String, u64, u64)> {
        let mut classnumber: u64 = 0;
        let device: String;
        let mut parentclass: u64 = 1;
        if devclass.contains(':') {
            let parts: Vec<&str> = devclass.splitn(4, ':').collect();
            if parts.len() > 3 {
                return Err(self.tc_err(format!("Invalid INTERFACE:CLASS ({})", devclass)));
            }
            let (d0, number_s, subnumber) = (parts[0], parts[1], parts.get(2).copied());
            let number: u64;
            let mut cls: Option<u64>;
            if static_re!(r"^[\da-fA-F]+$").is_match(d0) && !self.tc.devices.contains_key(d0) {
                let n = hex_value(d0).unwrap_or(0);
                cls = hex_value(number_s);
                device = self.dev_by_number(&n.to_string())?;
                number = n;
            } else {
                cls = hex_value(number_s);
                device = self.dev_by_number(d0)?;
                number = self.tc.devices[&device].number as u64;
            }
            if let Some(sub) = subnumber {
                let Some(c) = cls.filter(|c| *c != 0) else {
                    return Err(self.tc_err(format!("Invalid interface/class number ({})", devclass)));
                };
                parentclass = c;
                cls = hex_value(sub);
            }
            match cls {
                Some(c) if c != 0 && c < 0x8000 => classnumber = c,
                _ => return Err(self.tc_err(format!("Invalid interface/class number ({})", devclass))),
            }
            if classnumber == 1 {
                return Err(self.tc_err("Reserved class number (1)"));
            }
            if self.tc.classes.get(&device).is_some_and(|m| m.contains_key(&(classnumber as u32))) {
                return Err(self.tc_err(format!("Duplicate interface:class number ({}:{}}}", number, classnumber)));
            }
        } else {
            device = self.dev_by_number(devclass)?;
            if self.tc.devices[&device].classify {
                return Err(self.err(ErrorKind::Missing, "Missing class NUMBER"));
            }
        }
        Ok((device, classnumber, parentclass))
    }

    /// The MARK column: its filter priority, and the class number when
    /// only the INTERFACE was given.
    fn tc_class_mark(&mut self, w: &mut TcClassEntry) -> Result<()> {
        if let Some(mark) = w.mark.clone() {
            if u64::from(self.cx.cfg.conf.tc_bits) == 0 {
                return Err(self.tc_err("MARK may not be specified when TC_BITS=0"));
            }
            if w.devref.classify {
                return Err(self.tc_err("MARK may not be specified for an interface with the 'classify' option"));
            }
            let (m, priority) = match mark.split_once(':') {
                Some((m, p)) => (m.to_string(), Some(p.to_string())),
                None => (mark, None),
            };
            if let Some(p) = priority.filter(|p| !p.is_empty()) {
                w.markprio = Some(self.validate_filter_priority(&p, "mark")?);
            } else {
                if w.prio.is_none() {
                    return Err(self.err(ErrorKind::Missing, "Missing mark priority"));
                }
                let mp = (w.prio_n << 8) | 20;
                w.markprio = Some(mp);
                self.cx.diag.progress2(&format!("   Priority of the {} packet mark {} filter is {}", w.device, m, mp));
            }
            let Some(markval) = numeric_value(&m) else {
                return Err(self.tc_err("Invalid MARK ()"));
            };
            if markval > self.cx.cfg.conf.globals.tc_max {
                return Err(self.tc_err("MARK value too large"));
            }
            if markval == 0 {
                return Err(self.tc_err("MARK value must be non-zero"));
            }
            if w.classnumber != 0 {
                if w.classes.contains_key(&(w.classnumber as u32)) {
                    return Err(self.tc_err(format!("Duplicate Class NUMBER ({})", w.classnumber)));
                }
            } else {
                w.classnumber = if u64::from(self.cx.cfg.conf.tc_bits) >= 14 {
                    let d = self.tc.device_mut(&w.device);
                    let n = d.nextclass;
                    d.nextclass += 1;
                    n as u64
                } else {
                    hex_value(&format!("{}{}", self.tc.devnum, markval)).unwrap_or(0)
                };
                if w.classes.contains_key(&(w.classnumber as u32)) {
                    return Err(self.tc_err(format!("Duplicate MARK ({})", m)));
                }
            }
            w.mark = Some(m);
            w.markval = Some(markval);
        } else if w.classes.contains_key(&(w.classnumber as u32)) {
            return Err(self.tc_err(format!("Duplicate Class NUMBER ({})", w.classnumber)));
        }
        Ok(())
    }

    /// A sub-class: check the parent class, which now limits RATE and CEIL
    /// and is no longer a leaf.
    fn tc_class_parent(&mut self, w: &mut TcClassEntry) -> Result<()> {
        if w.parentclass != 1 {
            let parentnum = in_hexp(w.parentclass);
            let pref = w.classes.get(&(w.parentclass as u32)).filter(|p| p.occurs == 1);
            let Some(pref) = pref else {
                return Err(self.err(ErrorKind::Undefined, format!("Unknown Parent class ({})", parentnum)));
            };
            if truthy(&pref.dmax) {
                return Err(self.tc_err(format!("The class ({}) specifies UMAX and/or DMAX; it cannot serve as a parent", parentnum)));
            }
            if !pref.flow.is_empty() {
                return Err(self.tc_err(format!("The class ({}) specifies 'flow'; it cannot serve as a parent", parentnum)));
            }
            if pref.red {
                return Err(self.tc_err(format!("The class ({}) specifies 'red'; it cannot serve as a parent ", parentnum)));
            }
            if pref.lsceil != 0.0 {
                return Err(self.tc_err(format!("The class ({}) has an 'ls' curve; it cannot serve as a parent ", parentnum)));
            }
            if w.devref.default.unwrap_or(0) as u64 == w.parentclass {
                return Err(self.tc_err(format!("The default class ({}) may not have sub-classes", parentnum)));
            }
            w.ratemax = pref.rate;
            w.ratename = "the parent class's RATE";
            w.ceilmax = pref.ceiling;
            w.ceilname = "the parent class's CEIL";
            w.parent_guarantee = Some((pref.guarantee, pref.rate));
            // invariant: pref was found under parentclass in a copy of this
            // device's class map, and classes are never removed
            self.tc.classes_mut(&w.device).get_mut(&(w.parentclass as u32)).expect("parent class found before").leaf = false;
        }
        Ok(())
    }

    /// The RATE and CEIL columns (with an HFSC LS rate, DMAX and UMAX), the
    /// guaranteed rate of the parent or device; returns the new class.
    fn tc_class_rates(&mut self, w: &mut TcClassEntry) -> Result<TcClass> {
        let mut lsceil_s = String::new();
        let (mut umax, mut dmax) = (String::new(), String::new());
        if let Some(cp) = static_re!(r"^(.+):(.+)").captures(&w.ceil.clone()) {
            if w.devref.qdisc != "hfsc" {
                return Err(self.tc_err("An LS rate may only be specified for HFSC classes"));
            }
            lsceil_s = cp[1].to_string();
            w.ceil = cp[2].to_string();
        }
        let rate_v: f64;
        if w.devref.qdisc == "hfsc" {
            if let Some(rate) = &w.rate {
                let parts: Vec<&str> = rate.splitn(4, ':').collect();
                if parts.len() > 3 {
                    return Err(self.tc_err(format!("Invalid RATE ({})", rate)));
                }
                rate_v = self.convert_rate(w.ratemax, parts[0], "RATE", w.ratename)?;
                // Perl: convert_delay / convert_size
                let d = parts.get(1).copied().unwrap_or("");
                dmax = if !truthy(d) {
                    "0".into()
                } else if let Some(c) = static_re!(r"^(\d+(\.\d+)?)(ms)?$").captures(d) {
                    c[1].to_string()
                } else {
                    return Err(self.tc_err(format!("Invalid Delay ({})", d)));
                };
                let u = parts.get(2).copied().unwrap_or("");
                umax = if !truthy(u) {
                    String::new()
                } else if let Some(c) = static_re!(r"^(\d+)b?$").captures(u) {
                    c[1].to_string()
                } else {
                    return Err(self.tc_err(format!("Invalid Size ({})", u)));
                };
                if truthy(&umax) && !truthy(&dmax) {
                    return Err(self.tc_err("DMAX must be specified when UMAX is specified"));
                }
            } else {
                if !truthy(&lsceil_s) {
                    return Err(self.err(ErrorKind::Missing, "A RATE must be supplied"));
                }
                rate_v = 0.0;
            }
        } else {
            // (an omitted RATE is a zero rate)
            let Some(rate) = w.rate.as_deref() else {
                return Err(self.tc_err("RATE may not be zero"));
            };
            rate_v = self.convert_rate(w.ratemax, rate, "RATE", w.ratename)?;
        }
        if let Some((g, prate)) = w.parent_guarantee {
            let g = g + rate_v;
            // invariant: parent_guarantee is set only once the parent class was found
            self.tc.classes_mut(&w.device).get_mut(&(w.parentclass as u32)).expect("parent class found before").guarantee = g;
            if g > prate {
                self.warn(&format!("Total RATE of sub classes ({}kbits) exceeds RATE of parent class ({}kbits)", perl_num(g), perl_num(prate)));
            }
        } else {
            let d = self.tc.device_mut(&w.device);
            d.guarantee += rate_v;
            let g = d.guarantee;
            if g > w.full {
                self.warn(&format!("Total RATE of classes ({}kbits) exceeds OUT-BANDWIDTH ({}kbits)", perl_num(g), perl_num(w.full)));
            }
        }
        // (`-` after the LS rate in `lsceil:-` is no CEIL)
        let ceiling = if !w.ceil.is_empty() && w.ceil != "-" { self.convert_rate(w.ceilmax, &w.ceil, "CEIL", w.ceilname)? } else { 0.0 };
        let lsceil = if truthy(&lsceil_s) { self.convert_rate(w.ceilmax, &lsceil_s, "LSCEIL", w.ceilname)? } else { 0.0 };
        let tcref = TcClass {
            rate: rate_v,
            umax,
            dmax,
            ceiling,
            lsceil,
            priority: w.prio.clone().unwrap_or_default(),
            mark: w.markval,
            markprio: w.markprio,
            occurs: 1,
            parent: w.parentclass as u32,
            leaf: true,
            limit: 127,
            ..Default::default()
        };
        if rate_v != 0.0 && ceiling != 0.0 && rate_v > ceiling {
            return Err(self.tc_err(format!("RATE ({}) exceeds CEIL ({})", perl_num(rate_v), perl_num(ceiling))));
        }
        Ok(tcref)
    }

    /// The OPTIONS column of a tcclasses entry.
    fn tc_class_options(&mut self, w: &mut TcClassEntry, tcref: &mut TcClass) -> Result<()> {
        let mut redopts: BTreeMap<String, String> = BTreeMap::new();
        redopts.insert("avpkt".into(), "1000".into());
        let mut codelopts: BTreeMap<String, String> = BTreeMap::new();
        if let Some(options) = w.options.clone() {
            for option in split_list1(&options.to_lowercase(), "option", false)? {
                self.tc_class_option(w, tcref, option, &mut redopts, &mut codelopts)?;
            }
        }
        Ok(())
    }

    /// One option of a tcclasses entry.
    fn tc_class_option(&mut self, w: &mut TcClassEntry, tcref: &mut TcClass, option: String, redopts: &mut BTreeMap<String, String>, codelopts: &mut BTreeMap<String, String>) -> Result<()> {
        let mut priority = 0;
        let (opt0, pri) = match option.split_once(':') {
            Some((o, p)) => (o.to_string(), Some(p.to_string())),
            None => (option.clone(), None),
        };
        let mut option = opt0;
        let pri_supplied = pri.as_deref().filter(|p| !p.is_empty());
        let optval = if option.starts_with("tos=") && option.len() > 4 { None } else { tos_option(&option) };
        if (option.starts_with("tos=") && option.len() > 4) || optval.is_some() {
            if let Some(pri) = pri_supplied {
                priority = self.validate_filter_priority(pri, "mark")?;
            } else {
                if w.prio.is_none() {
                    return Err(self.err(ErrorKind::Missing, "Missing TOS priority"));
                }
                priority = (w.prio_n << 8) | 15;
                self.cx.diag.progress2(&format!("   Priority of the {} {} filter is {}", w.device, option, priority));
            }
            if let Some(v) = optval {
                option = format!("tos={}", v);
            }
        } else if let Some(pri) = pri_supplied {
            option = format!("{}:{}", option, pri);
        }
        let not_occurs = |t: &TcClass, o: &str| -> Result<()> {
            if t.occurs > 1 {
                Err(self.tc_err(format!("The {} option is not valid with 'occurs", o)))
            } else {
                Ok(())
            }
        };
        if option == "default" {
            if self.tc.devices[&w.device].default.is_some_and(|d| d != 0) {
                return Err(self.tc_err(format!("Only one default class may be specified for device {}", w.device)));
            }
            not_occurs(tcref, &option)?;
            self.tc.device_mut(&w.device).default = Some(w.classnumber as u32);
        } else if let Some(c) = static_re!(r"tcp-ack(:(\d+|0x[0-0a-fA-F]))?$").captures(&option) {
            not_occurs(tcref, &option)?;
            if c.get(1).is_some() {
                tcref.tcp_ack = Some(self.validate_filter_priority(&c[2], "tcp-ack")?);
            } else {
                if w.prio.is_none() {
                    return Err(self.err(ErrorKind::Missing, "Missing tcp-ack priority"));
                }
                let ackpri = (w.prio_n << 8) | 10;
                tcref.tcp_ack = Some(ackpri);
                self.cx.diag.progress2(&format!("   Priority of the {} tcp-ack filter is {}", w.device, ackpri));
            }
        } else if static_re!(r"^tos=0x[0-9a-f]{2}$").is_match(&option) {
            not_occurs(tcref, &option)?;
            tcref.tos.push(format!("{}/0xff:{}", &option[4..], priority));
        } else if static_re!(r"^tos=0x[0-9a-f]{2}/0x[0-9a-f]{2}$").is_match(&option) {
            not_occurs(tcref, &option)?;
            tcref.tos.push(format!("{}:{}", &option[4..], priority));
        } else if let Some(f) = option.strip_prefix("flow=") {
            if tcref.pfifo {
                return Err(self.tc_err("The 'flow' option is not allowed with 'pfifo'"));
            }
            if tcref.red {
                return Err(self.tc_err("The 'flow' option is not allowed with 'red'"));
            }
            tcref.flow = self.process_flow(f)?;
        } else if option == "pfifo" {
            if !tcref.flow.is_empty() {
                return Err(self.tc_err("The 'pfifo' option is not allowed with 'flow='"));
            }
            if tcref.red {
                return Err(self.tc_err("The 'pfifo' option is not allowed with 'red='"));
            }
            if tcref.fq_codel {
                return Err(self.tc_err("The 'pfifo' option is not allowed with 'fq_codel='"));
            }
            tcref.pfifo = true;
        } else if let Some(c) = static_re!(r"^occurs=(\d+)$").captures(&option) {
            self.tc_class_occurs(w, tcref, &c[1])?;
        } else if let Some(c) = static_re!(r"^limit=(\d+)$").captures(&option) {
            if tcref.pfifo {
                self.warn("limit ignored with pfifo queuing");
            }
            let l: u64 = c[1].parse().unwrap_or(0);
            if !(3..=128).contains(&l) {
                return Err(self.tc_err(format!("Invalid limit ({})", &c[1])));
            }
            tcref.limit = l as u32;
        } else if let Some(list) = option.strip_prefix("red=") {
            self.tc_class_red(tcref, list, redopts)?;
        } else if static_re!(r"^fq_codel(?:=.+)?$").is_match(&option) {
            self.tc_class_fq_codel(tcref, &option, codelopts)?;
        } else {
            return Err(self.tc_err(format!("Unknown option ({})", option)));
        }
        Ok(())
    }

    /// The `occurs=<number>` option of a tcclasses entry.
    fn tc_class_occurs(&mut self, w: &mut TcClassEntry, tcref: &mut TcClass, val: &str) -> Result<()> {
        let val = val.to_string();
        let o = numeric_value(&val);
        if self.cx.family == Family::Ipv6 {
            return Err(self.tc_err("The 'occurs' option is only valid for IPv4"));
        }
        if w.devref.classify {
            return Err(self.tc_err("The 'occurs' option may not be used with 'classify'"));
        }
        let Some(o) = o.filter(|o| *o > 1 && *o <= 256) else {
            return Err(self.tc_err(format!("Invalid 'occurs' ({})", val)));
        };
        if o > self.cx.cfg.conf.globals.tc_max {
            return Err(self.tc_err(format!("Invalid 'occurs' ({})", val)));
        }
        if tcref.occurs > 1 {
            return Err(self.tc_err("Duplicate 'occurs'"));
        }
        if self.tc.devices[&w.device].default == Some(w.classnumber as u32) {
            return Err(self.tc_err("The 'occurs' option is not valid with 'default'"));
        }
        if !tcref.tos.is_empty() {
            return Err(self.tc_err("The 'occurs' option is not valid with 'tos'"));
        }
        if let Some(mark) = &w.mark {
            self.warn(&format!("MARK ({}) is ignored on an occurring class", mark));
        }
        w.occurs = o;
        tcref.occurs = o as u32;
        self.tc.device_mut(&w.device).occurs = true;
        Ok(())
    }

    /// The `red=(<option>[=<value>],...)` option of a tcclasses entry.
    fn tc_class_red(&mut self, tcref: &mut TcClass, list: &str, redopts: &mut BTreeMap<String, String>) -> Result<()> {
        if !tcref.flow.is_empty() {
            return Err(self.tc_err("The 'red=' option is not allowed with 'flow='"));
        }
        if tcref.pfifo {
            return Err(self.tc_err("The 'red=' option is not allowed with 'pfifo'"));
        }
        if tcref.fq_codel {
            return Err(self.tc_err("The 'pfifo' option is not allowed with 'fq_codel='"));
        }
        tcref.red = true;
        for redopt in self.tc_split_list(list, "'red' option list")? {
            let Some(c) = static_re!(r"^([a-z]+)(?:=(([01]?\.)?(\d{1,8})))?$").captures(&redopt) else {
                return Err(self.tc_err(format!("Invalid RED option specification ({})", redopt)));
            };
            let name = c[1].to_string();
            let Some(t) = red_type(&name) else {
                return Err(self.tc_err(format!("Invalid RED option ({})", name)));
            };
            let v = c.get(2).map(|m| m.as_str().to_string());
            if let Some(v2) = v.as_deref().filter(|v| truthy(v)) {
                if t == OptType::None {
                    return Err(self.tc_err(format!("The {} option does not take a value", name)));
                }
                if c.get(3).is_some_and(|m| truthy(m.as_str())) {
                    if t == OptType::Integer {
                        return Err(self.tc_err(format!("The {} option requires an integer value", name)));
                    }
                    if v2.parse::<f64>().unwrap_or(0.0) > 1.0 {
                        return Err(self.tc_err(format!("The value of {} must be <= 1", name)));
                    }
                } else if t == OptType::Float {
                    return Err(self.tc_err(format!("The {} option requires a value 0 <= value <= 1", name)));
                }
            } else if t != OptType::None {
                return Err(self.tc_err(format!("The {} option requires a value", name)));
            }
            redopts.insert(name, v.unwrap_or_default());
        }
        for o in ["limit", "min", "max", "avpkt", "burst", "probability"] {
            if !redopts.get(o).is_some_and(|v| truthy(v)) {
                return Err(self.tc_err(format!("The {} 'red' option is required", o)));
            }
        }
        let n = |k: &str| redopts.get(k).and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0);
        if n("max") < 2.0 * n("min") {
            return Err(self.tc_err("The 'max' red option must be at least 2 * 'min'"));
        }
        if n("limit") < 2.0 * n("min") {
            return Err(self.tc_err("The 'limit' red option must be at least 2 * 'max'"));
        }
        if redopts.contains_key("ecn") {
            redopts.insert("ecn".into(), "1".into());
        }
        tcref.redopts = redopts.clone();
        Ok(())
    }

    /// The `fq_codel[=(<option>[=<value>],...)]` option of a tcclasses entry.
    fn tc_class_fq_codel(&mut self, tcref: &mut TcClass, option: &str, codelopts: &mut BTreeMap<String, String>) -> Result<()> {
        if tcref.red {
            return Err(self.tc_err("The 'fq_codel' option is not allowed with 'red='"));
        }
        if tcref.pfifo {
            return Err(self.tc_err("The 'fq_codel' option is not allowed with 'pfifo'"));
        }
        tcref.fq_codel = true;
        let list = option.trim_start_matches("fq_codel").trim_start_matches('=').to_string();
        for copt in self.tc_split_list(&list, "'fq_codel' option list")? {
            let Some(c) = static_re!(r"^([a-z]+)(?:=((?:\d+)(ms)?))?$").captures(&copt) else {
                return Err(self.tc_err(format!("Invalid fq_codel option specification ({})", copt)));
            };
            let name = c[1].to_string();
            let Some(t) = codel_type(&name) else {
                return Err(self.tc_err(format!("Invalid CODEL option ({})", name)));
            };
            let v = c.get(2).map(|m| m.as_str().to_string());
            if v.as_deref().is_some_and(truthy) {
                if t == OptType::None {
                    return Err(self.tc_err(format!("The {} option does not take a value", name)));
                }
                if c.get(3).is_some() {
                    if t == OptType::Integer {
                        return Err(self.tc_err(format!("The {} option requires an integer value", name)));
                    }
                } else if t == OptType::Interval {
                    return Err(self.tc_err(format!("The {} option requires an interval value", name)));
                }
            } else if t != OptType::None {
                return Err(self.tc_err(format!("The {} option requires a value", name)));
            }
            codelopts.insert(name, v.unwrap_or_default());
        }
        if codelopts.contains_key("ecn") {
            if codelopts.contains_key("noecn") {
                return Err(self.tc_err("The 'ecn' and 'noecn' fq_codel options are mutually exclusive"));
            }
            codelopts.insert("ecn".into(), "1".into());
        } else if codelopts.contains_key("noecn") {
            codelopts.insert("noecn".into(), "1".into());
        } else {
            codelopts.insert("ecn".into(), "1".into());
        }
        tcref.codelopts = codelopts.clone();
        Ok(())
    }

    /// Record the class, and the classes an `occurs` class adds after it.
    fn add_tc_class(&mut self, w: TcClassEntry, mut tcref: TcClass, text: &str) -> Result<()> {
        let TcClassEntry { mark, device, mut classnumber, parentclass, mut occurs, devref, .. } = w;
        if !(devref.classify || occurs > 1) && mark.is_none() {
            return Err(self.err(ErrorKind::Missing, "Missing MARK"));
        }
        if tcref.flow.is_empty() {
            tcref.flow = devref.flow.clone();
        }
        if tcref.flow.is_empty() && !tcref.pfifo {
            tcref.pfifo = devref.pfifo;
        }
        let base = tcref.clone();
        self.tc.classes_mut(&device).insert(classnumber as u32, tcref);
        self.tc.classlist.push((device.clone(), classnumber as u32));
        while {
            occurs -= 1;
            occurs > 0
        } {
            classnumber += 1;
            if self.tc.classes[&device].contains_key(&(classnumber as u32)) {
                return Err(self.tc_err(format!("Duplicate class number ({})", classnumber)));
            }
            let copy = TcClass {
                rate: base.rate,
                ceiling: base.ceiling,
                priority: base.priority.clone(),
                // (no mark filter: occurs is 0)
                mark: None,
                markprio: base.markprio,
                flow: base.flow.clone(),
                pfifo: base.pfifo,
                occurs: 0,
                parent: parentclass as u32,
                limit: base.limit,
                red: base.red,
                redopts: base.redopts.clone(),
                fq_codel: base.fq_codel,
                codelopts: base.codelopts.clone(),
                ..Default::default()
            };
            self.tc.classes_mut(&device).insert(classnumber as u32, copy);
            self.tc.classlist.push((device.clone(), classnumber as u32));
        }
        self.cx.diag.progress(&format!("  Tcclass \"{}\" Compiled.", text));
        Ok(())
    }

    /// Common start of process_tc_filter1/2: (device, devnum, prio).
    fn tc_filter_target(&mut self, devclass: &str, priority: Option<&str>) -> Result<Option<(String, String, u64)>> {
        let parts: Vec<&str> = devclass.splitn(3, ':').collect();
        let (dev, class) = (parts[0], parts.get(1).copied().unwrap_or(""));
        if parts.len() > 2 || !truthy(dev) || !truthy(class) {
            return Err(self.tc_err(format!("Invalid INTERFACE:CLASS ({})", devclass)));
        }
        let device = if static_re!(r"^[\da-fA-F]+$").is_match(dev) && !self.tc.devices.contains_key(dev) {
            self.dev_by_number(&hex_value(dev).unwrap_or(0).to_string())?
        } else {
            self.dev_by_number(dev)?
        };
        let filterpri = self.tc.devices[&device].filterpri as u64;
        let prio;
        let mut fp = filterpri;
        if let Some(priority) = priority {
            prio = self.validate_filter_priority(priority, "filter")?;
            if prio > fp {
                fp = prio;
            }
        } else {
            prio = filterpri + 1;
            fp = prio;
            if prio > 65535 {
                return Err(self.tc_err("Filter priority overflow"));
            }
        }
        self.tc.device_mut(&device).filterpri = fp as u32;
        let devnum = in_hexp(self.tc.devices[&device].number as u64);
        let Some(classes) = self.tc.classes.get(&device) else {
            return Err(self.tc_err(format!("No Classes were defined for INTERFACE {}", device)));
        };
        let Some(classnum) = hex_value(class) else {
            return Err(self.tc_err(format!("Invalid CLASS ({})", class)));
        };
        let tcref = classes.get(&(classnum as u32)).filter(|t| t.occurs != 0);
        let Some(tcref) = tcref else {
            return Err(self.err(ErrorKind::Undefined, format!("Unknown CLASS ({})", devclass)));
        };
        if tcref.occurs > 1 {
            return Err(self.tc_err("Filters may not specify an occurring CLASS"));
        }
        if !tcref.leaf {
            self.warn(&format!("Filter specifying a non-leaf CLASS ({}:{}) ignored", devnum, class));
            return Ok(None);
        }
        Ok(Some((device, devnum, prio)))
    }

    /// The (port, mask) pairs that cover a tcfilters port or range `lo:hi`.
    // Perl: Chains.pm::expand_port_range
    pub(super) fn expand_port_range(&mut self, proto: u32, range: &str) -> Result<Vec<(Port, u16)>> {
        let pname = crate::ipaddrs::protocol_by_number(proto).unwrap_or_else(|| proto.to_string());
        // a run-time variable counts as port 0, as in Perl
        let mut port = |p: &str| -> Result<u16> {
            Ok(match self.validate_port(&pname, p)? {
                PortSpec::Single(Port(n)) => n,
                _ => 0,
            })
        };
        if let Some((first, last)) = range.split_once(':').filter(|_| static_re!(r"^(.*):(.*)$").is_match(range)) {
            // Perl's greedy `(.*):(.*)` splits at the last colon
            let (first, last) = match range.rfind(':') {
                Some(i) if first.contains(':') || last.contains(':') => (&range[..i], &range[i + 1..]),
                _ => (first, last),
            };
            if first.is_empty() && last.is_empty() {
                return Err(self.tc_err(format!("Invalid port range ({})", range)));
            }
            let first = if first.is_empty() { "0" } else { first };
            let last = if last.is_empty() { "65535" } else { last };
            let f = if first == "0" || numeric_value(first) == Some(0) { "1" } else { first };
            let mut first = u64::from(port(f)?);
            let last = u64::from(port(last)?) + 1;
            let mut result = Vec::new();
            while last > first {
                let ports = last - first;
                let mut mask: u64 = 0xffff;
                let mut y = 2u64;
                let mut z = 1u64;
                while first % y == 0 && y <= ports {
                    mask <<= 1;
                    z = y;
                    y <<= 1;
                }
                // first < last <= 65536
                result.push((Port(first as u16), (mask & 0xffff) as u16));
                first += z;
            }
            if result.is_empty() {
                return Err(self.tc_err(format!("Invalid port range ({})", range)));
            }
            Ok(result)
        } else {
            Ok(vec![(Port(port(range)?), 0xffff)])
        }
    }

    fn decompose_net(&self, fam: Family, net: &str) -> Result<(String, u32)> {
        let ip = IpCtx::new(fam, self.cx.cfg.conf.defer_dns_resolution, &*self.cx.sys);
        let n = ip.validate_net_pair(net)?;
        let prefix = u32::from(n.net.prefix());
        Ok(match n.net {
            Net::V4(v4) => (v4.addr().to_string(), prefix),
            // the groups as written, without leading zeros (an embedded
            // IPv4 part as two groups)
            Net::V6(_) => (crate::ipaddrs::normalize_6addr(&n.addr_text), prefix),
        })
    }

    /// The (mask, value) pairs of the 32-bit words that a basic filter
    /// compares for the network `net`: one for IPv4, one per word of the
    /// prefix for IPv6. The kernel compares (data & mask) == value, so a full
    /// word has the mask 0xffffffff and the value has the host bits of the
    /// address cleared (Shorewall 5.2.9 used 0xffffff and kept the host bits;
    /// such filters never matched).
    // Perl: IPAddrs.pm::decompose_net_u32
    pub(super) fn decompose_net_u32(&self, fam: Family, net: &str) -> Result<Vec<(String, String)>> {
        let ip = IpCtx::new(fam, self.cx.cfg.conf.defer_dns_resolution, &*self.cx.sys);
        let n = ip.validate_net_pair(net)?;
        let pair = |mask: u32, value: u32| (format!("0x{:08x}", mask), format!("0x{:08x}", value & mask));
        let v6 = match n.net {
            Net::V4(v4) => return Ok(vec![pair(v4.mask(), u32::from(v4.addr()))]),
            Net::V6(v6) => v6,
        };
        let mut vlsm = u32::from(v6.prefix());
        // the four 32-bit words of the address
        let words: Vec<u32> = v6.addr().octets().chunks(4).map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]])).collect();
        let mut result = Vec::new();
        for &w in &words {
            if vlsm == 0 {
                break;
            }
            let bits = vlsm.min(32);
            result.push(pair(u32::MAX << (32 - bits), w));
            vlsm -= bits;
        }
        Ok(result)
    }

    fn tc_resolve_proto(&self, fam: Family, proto: &str) -> Result<u32> {
        match crate::ipaddrs::resolve_proto(fam, proto)? {
            Some(n) => Ok(n),
            None => Err(self.err(ErrorKind::Undefined, format!("Unknown PROTO ({})", proto))),
        }
    }

    fn tos_and_mask(&self, tos: &str, default_mask: &str) -> Result<(String, String)> {
        let tosval = tos_option(tos).unwrap_or(tos);
        if static_re!(r"^0x[0-9a-f]{2}$").is_match(tosval) {
            Ok((tosval.to_string(), default_mask.to_string()))
        } else if let Some(c) = static_re!(r"^(0x[0-9a-f]{2})/(0x[0-9a-f]{2})$").captures(tosval) {
            Ok((c[1].to_string(), c[2].to_string()))
        } else {
            Err(self.tc_err(format!("Invalid TOS ({})", tos)))
        }
    }

    // Perl: Tc.pm::process_tc_filter1 (u32 filters)
    fn process_tc_filter1(&mut self, fam: Family, cols: &TcFilterCols) -> Result<()> {
        let TcFilterCols { devclass, source, dest, proto, portlist, sportlist, tos, length, priority, text } = *cols;
        let Some((device, devnum, prio)) = self.tc_filter_target(devclass, priority)? else { return Ok(()) };
        let class = devclass.split(':').nth(1).unwrap_or("").to_string();
        let physical = self.tc.devices[&device].physical.clone();
        let filter;
        let mut matches = Vec::new();
        if let Some(source) = source {
            let (net, prefix) = self.decompose_net(fam, source)?;
            matches.push(U32Match::Src { net, prefix });
        }
        if let Some(dest) = dest {
            let (net, prefix) = self.decompose_net(fam, dest)?;
            matches.push(U32Match::Dst { net, prefix });
        }
        if let Some(tos) = tos {
            let (value, mask) = self.tos_and_mask(tos, "0xff")?;
            matches.push(U32Match::Tos { value, mask });
        }
        if let Some(length) = length {
            let len = numeric_value(length).unwrap_or(0);
            let Some(mask) = valid_length_mask(len) else {
                return Err(self.tc_err(format!("Invalid LENGTH ({})", length)));
            };
            matches.push(U32Match::Length { mask });
        }
        let mut protonumber = 0;
        if let Some(proto) = proto {
            protonumber = self.tc_resolve_proto(fam, proto)?;
            if protonumber != 0 {
                matches.push(U32Match::Protocol(protonumber));
            }
        }
        let head = U32Head { family: fam, physical, devnum, prio, matches };
        if portlist.is_none() && sportlist.is_none() {
            if !head.matches.is_empty() {
                filter = Some(U32Filter { head, class, ports: None });
            } else {
                self.warn("Degenerate tcfilter ignored");
                filter = None;
            }
        } else {
            if protonumber == 0 {
                return Err(self.tc_err("Ports may not be specified without a PROTO"));
            }
            let (table, new_table);
            if self.tc.lastrule.as_ref() == Some(&head) {
                table = self.tc.lasttnum.clone();
                new_table = false;
            } else {
                let d = self.tc.device_mut(&device);
                table = format!("{:03x}", d.tablenumber);
                d.tablenumber += 1;
                self.tc.lasttnum = table.clone();
                self.tc.lastrule = Some(head.clone());
                new_table = true;
            }
            let mut rules = Vec::new();
            if let Some(portlist) = portlist {
                if ![TCP, UDP, SCTP, ICMP].contains(&protonumber) {
                    return Err(self.tc_err("Only TCP, UDP, SCTP and ICMP may specify DEST PORT"));
                }
                for pr in self.tc_split_list(portlist, "port list")? {
                    if protonumber == ICMP {
                        if fam != Family::Ipv4 {
                            return Err(self.tc_err("ICMP not allowed with IPv6"));
                        }
                        if sportlist.is_some() {
                            return Err(self.tc_err("SOURCE PORT(S) are not allowed with ICMP"));
                        }
                        let v = crate::ipaddrs::validate_icmp(&pr)?;
                        rules.push(U32PortRule::Icmp(v));
                    } else if protonumber == IPV6_ICMP {
                        // unreachable in Perl too (rejected above)
                        return Err(self.tc_err("IPv6 ICMP not allowed with IPv4"));
                    } else {
                        for dport in self.expand_port_range(protonumber, &pr)? {
                            if let Some(sportlist) = sportlist {
                                for sr in self.tc_split_list(sportlist, "port list")? {
                                    for sport in self.expand_port_range(protonumber, &sr)? {
                                        rules.push(U32PortRule::Ports { dport: Some(dport), sport: Some(sport) });
                                    }
                                }
                            } else {
                                rules.push(U32PortRule::Ports { dport: Some(dport), sport: None });
                            }
                        }
                    }
                }
            } else {
                if ![TCP, UDP, SCTP].contains(&protonumber) {
                    return Err(self.tc_err("Only TCP, UDP and SCTP may specify SOURCE PORT"));
                }
                // (SPORT is given: not both port columns are omitted)
                for sr in self.tc_split_list(sportlist.unwrap_or_default(), "port list")? {
                    for sport in self.expand_port_range(protonumber, &sr)? {
                        rules.push(U32PortRule::Ports { dport: None, sport: Some(sport) });
                    }
                }
            }
            filter = Some(U32Filter { head, class, ports: Some(U32Ports { table, new_table, proto: protonumber, rules }) });
        }
        self.tc.device_mut(&device).filters.extend(filter.map(TcFilter::U32));
        self.tc.script.blank_line = true;
        self.cx.diag.progress(&format!("  {} TC Filter \"{}\" Compiled", if fam == Family::Ipv4 { "IPv4" } else { "IPv6" }, text));
        Ok(())
    }

    // Perl: Tc.pm::handle_ematch
    //
    // `set[dst]` or `set[src,dst]` names the set `set` and gives the
    // directions of the ematch, one to six flags (`set[]`: the column's
    // direction). Perl's pattern took only pairs of flags
    // (`((?:src|dst)(?:,(?:src|dst))){0,5}`), so a set with one, three or
    // five flags kept them in its name (`ipset(set2[dst] dst)`, a set that
    // does not exist), and four flags gave the last two.
    fn handle_ematch(&mut self, setname: &str, option: &str) -> Result<Ematch> {
        if let Some(c) = static_re!(r"^\+\[(.+)\]$").captures(setname) {
            let sets = crate::chains::expand::split_host_list(&c[1], true)?;
            let mut all = Vec::new();
            for s in &sets {
                all.push(self.handle_ematch(s, option)?);
            }
            return Ok(Ematch::All(all));
        }
        if self.cx.cfg.conf.backend == crate::config::values::Backend::Nftables {
            return Err(self.err(
                ErrorKind::Unsupported,
                format!("The nftables back end (BACKEND=nftables) does not support sets in the tcfilters file ({}): tc cannot see the sets of nftables. Mark the packets in the mangle file and filter on the mark, or set BACKEND=iptables", setname),
            ));
        }
        self.require_capability(Cap::BasicEmatch, "IPSets", false)?;
        let mut setname = setname.to_string();
        let mut options = option.to_string();
        if let Some(c) = static_re!(r"^(.*)\[([1-6])\]$").captures(&setname.clone()) {
            setname = c[1].to_string();
            let mut count: u32 = c[2].parse().unwrap_or(1);
            while {
                count -= 1;
                count > 0
            } {
                options.push_str(&format!(",{}", option));
            }
        } else if let Some(c) = static_re!(r"^(.*)\[((?:src|dst)(?:,(?:src|dst)){0,5})?\]$").captures(&setname.clone()) {
            setname = c[1].to_string();
            if let Some(m) = c.get(2).filter(|m| !m.as_str().is_empty()) {
                options = m.as_str().to_string();
            }
            if self.cx.cfg.conf.ipset_warnings {
                let first = options.split(',').next().unwrap_or("");
                if first != option {
                    let t = if option == "src" { "Source" } else { "Destination" };
                    self.warn(&format!("The '{}' ipset flag is used in a {} column", first, t));
                }
            }
        }
        let setname = setname.replacen('+', "", 1);
        self.tc.ipsets.insert(setname.clone());
        Ok(Ematch::Set { name: setname, options })
    }

    // Perl: Tc.pm::process_tc_filter2 (basic filters)
    fn process_tc_filter2(&mut self, fam: Family, cols: &TcFilterCols) -> Result<()> {
        let TcFilterCols { devclass, source, dest, proto, portlist, sportlist, tos, length, priority, text } = *cols;
        let Some((device, devnum, prio)) = self.tc_filter_target(devclass, priority)? else { return Ok(()) };
        let class = devclass.split(':').nth(1).unwrap_or("").to_string();
        let physical = self.tc.devices[&device].physical.clone();
        let mut f = BasicFilter { family: fam, physical, devnum, prio, class, tos: None, length: None, proto: None, ports: None, src: None, dst: None };
        if let Some(tos) = tos {
            f.tos = Some(self.tos_and_mask(tos, "0xfc")?);
        }
        if let Some(length) = length {
            let len = numeric_value(length).unwrap_or(0);
            let Some(mask) = valid_length_mask(len) else {
                return Err(self.tc_err(format!("Invalid LENGTH ({})", length)));
            };
            f.length = Some((mask, len));
        }
        let mut protonumber = 0;
        if let Some(proto) = proto {
            protonumber = self.tc_resolve_proto(fam, proto)?;
            if protonumber != 0 {
                f.proto = Some(protonumber);
            }
        }
        if portlist.is_some() || sportlist.is_some() {
            if protonumber == 0 {
                return Err(self.tc_err("Ports may not be specified without a PROTO"));
            }
            if let Some(portlist) = portlist {
                if ![TCP, UDP, SCTP, ICMP].contains(&protonumber) {
                    return Err(self.tc_err("Only TCP, UDP, SCTP and ICMP may specify DEST PORT"));
                }
                if protonumber == ICMP {
                    if fam != Family::Ipv4 {
                        return Err(self.tc_err("ICMP not allowed with IPv6"));
                    }
                    if sportlist.is_some() {
                        return Err(self.tc_err("SOURCE PORT(S) are not allowed with ICMP"));
                    }
                    let mut types = Vec::new();
                    for t in self.tc_split_list(portlist, "icmp type")? {
                        let v = crate::ipaddrs::validate_icmp(&t)?;
                        // `any` is type 0
                        let (ty, code) = (u16::from(v.typ.unwrap_or(0)), u16::from(v.code.unwrap_or(0)));
                        types.push((ty << 8) | code);
                    }
                    f.ports = Some(BasicPorts::Icmp(types));
                } else {
                    let mut dports = Vec::new();
                    for p in self.tc_split_list(portlist, "port list")? {
                        dports.extend(self.expand_port_range(protonumber, &p)?);
                    }
                    let mut sports = None;
                    if let Some(sportlist) = sportlist {
                        let mut list = Vec::new();
                        for s in self.tc_split_list(sportlist, "port list")? {
                            list.extend(self.expand_port_range(protonumber, &s)?);
                        }
                        sports = Some(list);
                    }
                    f.ports = Some(BasicPorts::Dest { dports, sports });
                }
            } else {
                if ![TCP, UDP, SCTP].contains(&protonumber) {
                    return Err(self.tc_err("Only TCP, UDP and SCTP may specify SOURCE PORT"));
                }
                let mut list = Vec::new();
                // (SPORT is given: not both port columns are omitted)
                for s in self.tc_split_list(sportlist.unwrap_or_default(), "port list")? {
                    list.extend(self.expand_port_range(protonumber, &s)?);
                }
                f.ports = Some(BasicPorts::Source(list));
            }
        }
        for (val, opt) in [(source, "src"), (dest, "dst")] {
            let Some(val) = val else {
                continue;
            };
            let addr = if val.starts_with('+') { BasicAddr::Sets(self.handle_ematch(val, opt)?) } else { BasicAddr::Net(self.decompose_net_u32(fam, val)?) };
            if opt == "src" {
                f.src = Some(addr);
            } else {
                f.dst = Some(addr);
            }
        }
        if f.tos.is_some() || f.length.is_some() || f.proto.is_some() || f.src.is_some() || f.dst.is_some() {
            self.tc.device_mut(&device).filters.push(TcFilter::Basic(f));
            self.tc.script.blank_line = true;
            self.cx.diag.progress(&format!("  {} TC Filter \"{}\" Compiled", if fam == Family::Ipv4 { "IPv4" } else { "IPv6" }, text));
        } else {
            self.warn("Degenerate filter ignored");
        }
        Ok(())
    }

    // Perl: Tc.pm::process_tc_filter
    fn process_tc_filter(&mut self, fam: Family, text: &str) -> Result<()> {
        let [devclass, source, dest, protos, portlist, sportlist, tos, length, priority] =
            self.tc_split(text, "tcfilters file", &["class", "source", "dest", "proto", "dport", "sport", "tos", "length", "priority"])?;
        let Some(devclass) = devclass else {
            return Err(self.err(ErrorKind::Missing, "CLASS must be specified"));
        };
        let basic = self.cx.cfg.conf.basic_filters;
        for proto in self.tc_column_list(protos.as_deref(), "Protocol")? {
            let cols = TcFilterCols {
                devclass: &devclass,
                source: source.as_deref(),
                dest: dest.as_deref(),
                proto: proto.as_deref(),
                portlist: given_list(portlist.as_deref()),
                sportlist: given_list(sportlist.as_deref()),
                tos: tos.as_deref(),
                length: length.as_deref(),
                priority: priority.as_deref(),
                text,
            };
            if basic {
                self.process_tc_filter2(fam, &cols)?;
            } else {
                self.process_tc_filter1(fam, &cols)?;
            }
        }
        Ok(())
    }

    // Perl: Tc.pm::process_tcfilters
    fn process_tcfilters(&mut self) -> Result<()> {
        if !self.open_file("tcfilters", 1, false, false, 1)? {
            return Ok(());
        }
        // None = ALL
        let mut fam = Some(self.cx.family);
        let mut first = true;
        while let Some(l) = self.read(crate::config::reader::ReadOpts::NORMAL_READ)? {
            if first {
                first = false;
                self.cx.diag.progress2(&format!("Compiling {}...", self.cx.cfg.config_path.find_file("tcfilters").display()));
            }
            match l.text.trim() {
                "IPV4" => fam = Some(Family::Ipv4),
                "IPV6" => fam = Some(Family::Ipv6),
                "ALL" => fam = None,
                _ => match fam {
                    Some(f) => self.process_tc_filter(f, &l.text)?,
                    None => {
                        for f in [Family::Ipv4, Family::Ipv6] {
                            self.process_tc_filter(f, &l.text)?;
                        }
                    }
                },
            }
        }
        self.cx.location = None;
        Ok(())
    }

    // Perl: Tc.pm::process_traffic_shaping
    fn process_traffic_shaping(&mut self) -> Result<()> {
        self.tc.lastrule = None;
        self.read_tc_file("tcdevices", Self::validate_tc_device)?;
        self.tc.devnum = if self.tc.devnum > 10 { 10 } else { 1 };
        self.read_tc_file("tcclasses", Self::validate_tc_class)?;
        self.process_tcfilters()?;
        self.shaped_devices()
    }

    /// Read the tcdevices or tcclasses file, passing each entry to `entry`.
    fn read_tc_file(&mut self, file: &str, entry: fn(&mut Self, &str) -> Result<()>) -> Result<()> {
        if self.open_file(file, 1, false, false, 1)? {
            let mut first = true;
            while let Some(l) = self.read(crate::config::reader::ReadOpts::NORMAL_READ)? {
                if first {
                    first = false;
                    self.cx.diag.progress2(&format!("Compiling {}...", self.cx.cfg.config_path.find_file(file).display()));
                }
                entry(self, &l.text)?;
            }
            self.cx.location = None;
        }
        Ok(())
    }

    /// The class setup of each device with traffic shaping (the class
    /// ids only, with TC_ENABLED=Shared).
    // Perl: Tc.pm::process_traffic_shaping
    fn shaped_devices(&mut self) -> Result<()> {
        let shared = self.cx.cfg.conf.tc_enabled.value == TcEnabled::Shared;
        let mut sfq: usize = 0;
        let mut sfqinhex = String::new();
        let devnums = self.tc.devnums.clone();
        let next_sfq = |sfq: &mut usize| {
            loop {
                *sfq += 1;
                if !devnums.get(*sfq).is_some_and(|d| d.is_some()) {
                    break;
                }
            }
            in_hexp(*sfq as u64)
        };
        for devname in self.tc.devlist.clone() {
            let devref = self.tc.devices[&devname].clone();
            let Some(default) = devref.default else {
                return Err(self.tc_err(format!("No default class defined for device {}", devname)));
            };
            let devnum = in_hexp(devref.number as u64);
            let r2q = calculate_r2q(&devref.out_bandwidth).map_err(|m| self.tc_err(m))?;
            let device = self.physical_of(&devname);
            let classes: Vec<u32> = self.tc.classlist.iter().filter(|(d, _)| *d == devname).map(|(_, c)| *c).collect();
            if shared {
                for decimal in classes {
                    self.tc.classids.insert(format!("{}:{}", devnum, in_hexp(decimal as u64)), devname.clone());
                }
                continue;
            }
            let var = self.cx.var_bases.var_base(&device);
            let basic_filter = if devref.in_bandwidth.is_some() { self.cx.cfg.caps.have(Cap::BasicFilter) } else { false };
            let redirected = devref.redirected.iter().map(|r| self.physical_of(r)).collect();
            let mut setup = Vec::new();
            for decimal in classes {
                let tcref = &self.tc.classes[&devname][&decimal];
                let (leaf, queued) = (tcref.leaf, tcref.red || tcref.fq_codel || !tcref.pfifo);
                let rate = format!("{}kbit", perl_num(tcref.rate));
                self.tc.classids.insert(format!("{}:{}", devnum, in_hexp(decimal as u64)), devname.clone());
                let quantum = if devref.qdisc == "htb" {
                    Some(calculate_quantum(&rate, calculate_r2q(&devref.out_bandwidth).map_err(|m| self.tc_err(m))?).map_err(|m| self.tc_err(m))?)
                } else {
                    None
                };
                if leaf && queued {
                    sfqinhex = next_sfq(&mut sfq);
                }
                setup.push(ShapedClass { number: decimal, quantum, handle: sfqinhex.clone() });
            }
            self.tc.script.functions.push(TcFunction::Shaped(ShapedDevice {
                name: devname,
                physical: device,
                var,
                default,
                r2q: r2q.trunc() as i64,
                basic_filter,
                redirected,
                classes: setup,
            }));
        }
        Ok(())
    }

    /// Add a rule of the tcpri file: `matches`, then those of HELPER
    /// (Perl: add_rule with $expandports).
    fn add_tcpri_rule(&mut self, chain: ChainId, mut matches: Vec<Match>, helper: &[Match], target: &str) -> Result<()> {
        matches.extend(helper.iter().cloned());
        let matches = self.merge_matches(&matches.into())?;
        self.add_rule_expandports(chain, target, matches)
    }

    // Perl: Tc.pm::process_tc_priority1
    fn process_tc_priority1(&mut self, cols: &TcPriCols) -> Result<()> {
        let TcPriCols { band, proto, dports, sports, address, interface, helper, format } = *cols;
        if !numeric_value(band).is_some_and(|v| v != 0 && v <= 3) {
            return Err(self.tc_err(format!("Invalid PRIORITY ({})", band)));
        }
        let helper = self.do_helper(helper)?;
        let mut rule = format!("MARK --set-mark {}", band);
        if self.cx.cfg.caps.feature(Cap::Exmark) {
            rule.push_str(&format!("/{}", in_hex(self.cx.cfg.conf.globals.tc_mask)));
        }
        if let Some(interface) = interface {
            if !(address.is_none() && proto.is_none() && dports.is_none() && sports.is_none()) {
                return Err(self.tc_err("Invalid combination of columns"));
            }
            let fwd = self.chains.id(Table::Mangle, "tcfor")?;
            let m = self.match_source_dev(interface, false)?;
            self.add_tcpri_rule(fwd, m, &helper, &rule)?;
        } else {
            let post = self.chains.id(Table::Mangle, "tcpost")?;
            if let Some(address) = address {
                if !(proto.is_none() && dports.is_none() && sports.is_none()) {
                    return Err(self.tc_err("Invalid combination of columns"));
                }
                let m = self.match_net(address, crate::chains::Restriction::empty(), true, None)?;
                self.add_tcpri_rule(post, m, &helper, &rule)?;
            } else {
                let m = self.do_proto(proto, dports, sports, false)?;
                self.add_tcpri_rule(post, m, &helper, &rule)?;
                if dports.is_some() {
                    // (PROTO is given: do_proto rejects ports without it)
                    let proto = proto.unwrap_or_default();
                    let protocol = crate::ipaddrs::resolve_proto(self.cx.family, proto).ok().flatten().unwrap_or(0);
                    if proto.starts_with("ipp2p") {
                        if !self.prov.routemarked_interfaces.is_empty() && u64::from(self.cx.cfg.conf.provider_offset) == 0 {
                            return Err(self.tc_err("ipp2p may not be used when there are tracked providers and PROVIDER_OFFSET=0"));
                        }
                        self.tc.ipp2p = true;
                    } else if format == 1 && protocol != ICMP && protocol != IPV6_ICMP {
                        let m = self.do_proto(Some(proto), None, dports, false)?;
                        self.add_tcpri_rule(post, m, &helper, &rule)?;
                    }
                }
            }
        }
        Ok(())
    }

    // Perl: Tc.pm::process_tc_priority
    fn process_tc_priority(&mut self, text: &str) -> Result<()> {
        let format = self.cx.reader.file_format;
        let [band, protos, dports, sports, address, interface, helper] = if format == 1 {
            let [band, protos, dports, address, interface, helper] = self.tc_split(text, "tcpri", &["band", "proto", "port", "address", "interface", "helper"])?;
            [band, protos, dports, None, address, interface, helper]
        } else {
            self.tc_split(text, "tcpri", &["band", "proto", "port", "sport", "address", "interface", "helper"])?
        };
        let Some(band) = band else {
            return Err(self.err(ErrorKind::Missing, "BAND must be specified"));
        };
        if [&protos, &dports, &sports, &address, &interface, &helper].iter().all(|c| c.is_none()) {
            return Err(self.tc_err("Invalid tcpri entry"));
        }
        if !numeric_value(&band).is_some_and(|v| v != 0 && v <= 3) {
            return Err(self.tc_err(format!("Invalid PRIORITY ({})", band)));
        }
        for proto in self.tc_column_list(protos.as_deref(), "Protocol")? {
            let cols = TcPriCols {
                band: &band,
                proto: proto.as_deref(),
                dports: dports.as_deref(),
                sports: sports.as_deref(),
                address: address.as_deref(),
                interface: interface.as_deref(),
                helper: helper.as_deref(),
                format,
            };
            self.process_tc_priority1(&cols)?;
        }
        Ok(())
    }

    // Perl: Tc.pm::process_tcpri
    fn process_tcpri(&mut self) -> Result<()> {
        let f = self.cx.cfg.config_path.find_file("tcinterfaces");
        if !self.open_file("tcpri", 2, true, false, 1)? {
            return Ok(());
        }
        let mut first = true;
        while let Some(l) = self.read(crate::config::reader::ReadOpts::NORMAL_READ)? {
            if first {
                first = false;
                let f1 = self.cx.cfg.config_path.find_file("tcpri");
                self.cx.diag.progress2(&format!("Compiling {}...", f1.display()));
                if self.tc.devlist.is_empty() && self.cx.family == Family::Ipv4 {
                    self.warn(&format!("There are entries in {} but {} was empty", f1.display(), f.display()));
                }
            }
            self.process_tc_priority(&l.text)?;
        }
        self.cx.location = None;
        if self.tc.ipp2p {
            let post = self.chains.id(Table::Mangle, "tcpost")?;
            let mask = in_hex(self.cx.cfg.conf.globals.tc_mask);
            let t = format!("CONNMARK --restore-mark --ctmask {}", mask);
            self.chains.insert_ijump(post, Jump::J, To::Name(&t), 0, vec![Match::module("mark", format!("--mark 0/{}", mask))])?;
            self.chains.insert_ijump(post, Jump::J, To::Name("RETURN"), 1, vec![Match::module("mark", format!("! --mark 0/{}", mask))])?;
            let t = format!("CONNMARK --save-mark --mask {}", mask);
            self.chains.add_ijump(post, Jump::J, To::Name(&t), vec![Match::module("mark", format!("! --mark 0/{}", mask))])?;
        }
        Ok(())
    }

    /// The traffic-shaping part of setup_tc: tcpri, and what
    /// `setup_routing_and_traffic_shaping()` does (`TcScript::setup`): copy
    /// the tcstart file or call the `setup_<dev>_tc` functions.
    // Perl: Tc.pm::setup_tc, setup_traffic_shaping
    pub fn setup_tc_script(&mut self) -> Result<()> {
        if let Some(f) = self.cx.cfg.conf.globals.tc_script.clone() {
            // Perl copies the file at this point, so an error in it (a bad
            // INCLUDE or `?if`) stops the compile here, also for a preview:
            // copy it once to find out, and again in the script stage.
            crate::script::gen::append_file(self.cx, &mut crate::script::writer::Writer::new(), &f.display().to_string(), false)?;
            self.tc.script.setup = TcSetup::Script(f);
            return Ok(());
        }
        let tc = self.cx.cfg.conf.tc_enabled.value;
        if tc == TcEnabled::Simple {
            self.process_tcpri()?;
        }
        if !self.tc.devlist.is_empty() && tc != TcEnabled::Shared {
            let mut calls = Vec::new();
            for device in self.tc.devlist.clone() {
                let physical = self.cx.zones.known_interface(&device).map(|i| i.physical).unwrap_or(device);
                calls.push(self.cx.var_bases.var_base(&physical));
            }
            self.tc.script.setup = TcSetup::Calls(calls);
        }
        Ok(())
    }

    /// CLASSIFY with TC_ENABLED=Internal/Shared: the device of a class id.
    /// Returns (device, leaf).
    // Perl: Rules.pm::process_mangle_rule1 (CLASSIFY)
    pub fn tc_class_device(&self, classid: &str, class: &str, params: &str) -> Result<(String, bool)> {
        let Some(device) = self.tc.classids.get(classid).cloned() else {
            return Err(self.err(ErrorKind::Undefined, format!("Unknown Class ({})", params)));
        };
        if self.tc.devices.get(&device).is_some_and(|d| !d.redirected.is_empty()) {
            return Err(self.tc_err("IFB Classes may not be specified in tcrules"));
        }
        let leaf = hex_value(class).and_then(|c| self.tc.classes.get(&device).and_then(|m| m.get(&(c as u32)))).is_some_and(|t| t.leaf);
        Ok((device, leaf))
    }
}
