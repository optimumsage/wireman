//! wiremanctl: command-line client for the Wireman VPN service.
//!
//! Talks to `wireman-daemon` over the IPC socket via `wireman_core::ipc::Client`.
//! Arguments are parsed by hand (no clap) to keep the binary small.

use std::fmt::Display;
use std::io::{self, BufRead, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use wireman_core::import;
use wireman_core::ipc::{self, Client, ClientError, Request, Settings, TunnelState, TunnelStatus};
use wireman_core::profile::{Bypass, Profile, ProfileKind, ProfileSummary};

const INSTALL_HINT: &str = "hint: install and start the service with `sudo wireman-daemon install`";
const REDACTED: &str = "<hidden>";
const DEFAULT_LOG_LINES: usize = 100;
const SETTING_KEYS: [&str; 6] = [
    "kill_switch",
    "allow_lan",
    "allow_multiple",
    "auto_reconnect",
    "bypass_refresh_secs",
    "log_level",
];
const LOG_LEVELS: [&str; 4] = ["error", "warn", "info", "debug"];

const HELP: &str = "\
wiremanctl - control the Wireman VPN service

USAGE:
  wiremanctl [--socket PATH] <command> [args]

COMMANDS:
  list                              List profiles and their state
  status [--json]                   Show active tunnels
  up <name|id>                      Connect a profile
  down <name|id>                    Disconnect a profile
  down --all                        Disconnect every tunnel
  import <path>... [--name N]       Import profiles from files or bundles
  export <name|id> [-o FILE]        Write a profile to FILE (default: stdout)
  delete <name|id> [-y]             Delete a profile (asks unless -y)
  show <name|id> [--json] [--show-secrets]
                                    Show profile details
  bypass list [--profile P]         List bypass entries (global or per profile)
  bypass add <entry>... [--profile P]
  bypass remove <entry>... [--profile P]
  settings [--json]                 Show global settings
  settings set <key> <value>        Change a global setting. Keys:
                                    kill_switch, allow_lan, allow_multiple,
                                    auto_reconnect, bypass_refresh_secs,
                                    log_level
                                    (the openvpn path is admin-only: daemon.json)
  logs [<name|id>] [-n N]           Recent log lines (default 100)
  login <name|id> [--user U] [--password-stdin] [--key-password-stdin] [--save]
                                    Give OpenVPN credentials (read from stdin)
  update --check                    Check for a newer release (install it from the app)
  version                           Show version
  help                              Show this help

NAMES:
  A profile is matched by exact id, unique id prefix, or case-insensitive name.

EXIT CODES:
  0 success, 1 error, 2 usage error
";

// ---------------------------------------------------------------- errors

#[derive(Debug, PartialEq)]
pub enum CliError {
    /// Bad command line; exit 2.
    Usage(String),
    /// Runtime failure; exit 1.
    Failed(String),
}

fn usage<T>(msg: impl Into<String>) -> Result<T, CliError> {
    Err(CliError::Usage(msg.into()))
}

impl From<ClientError> for CliError {
    fn from(e: ClientError) -> Self {
        match e {
            ClientError::Unavailable(io) => CliError::Failed(format!("cannot reach the Wireman service ({io})\n{INSTALL_HINT}")),
            other => CliError::Failed(other.to_string()),
        }
    }
}

impl From<serde_json::Error> for CliError {
    fn from(e: serde_json::Error) -> Self {
        CliError::Failed(e.to_string())
    }
}

// ---------------------------------------------------------------- parsing

#[derive(Debug, PartialEq)]
pub struct Invocation {
    pub socket: Option<String>,
    pub command: Command,
}

#[derive(Debug, PartialEq)]
pub enum Command {
    Help,
    Version,
    UpdateCheck,
    List,
    Status { json: bool },
    Up(String),
    Down(DownTarget),
    Import { paths: Vec<String>, name: Option<String> },
    Export { target: String, output: Option<String> },
    Delete { target: String, yes: bool },
    Show { target: String, json: bool, show_secrets: bool },
    Bypass(BypassCmd),
    Settings(SettingsCmd),
    Logs { target: Option<String>, lines: usize },
    Login { target: String, user: Option<String>, password_stdin: bool, key_password_stdin: bool, save: bool },
}

#[derive(Debug, PartialEq)]
pub enum DownTarget {
    All,
    One(String),
}

#[derive(Debug, PartialEq)]
pub enum BypassCmd {
    List { profile: Option<String> },
    Add { entries: Vec<String>, profile: Option<String> },
    Remove { entries: Vec<String>, profile: Option<String> },
}

#[derive(Debug, PartialEq)]
pub enum SettingsCmd {
    Show { json: bool },
    Set { key: String, value: String },
}

/// A flag accepted by a subcommand.
struct Flag {
    long: &'static str,
    short: Option<&'static str>,
    takes_value: bool,
}

const F_JSON: Flag = Flag { long: "--json", short: None, takes_value: false };
const F_CHECK: Flag = Flag { long: "--check", short: None, takes_value: false };
const F_SHOW_SECRETS: Flag = Flag { long: "--show-secrets", short: None, takes_value: false };
const F_ALL: Flag = Flag { long: "--all", short: None, takes_value: false };
const F_YES: Flag = Flag { long: "--yes", short: Some("-y"), takes_value: false };
const F_NAME: Flag = Flag { long: "--name", short: None, takes_value: true };
const F_OUTPUT: Flag = Flag { long: "--output", short: Some("-o"), takes_value: true };
const F_PROFILE: Flag = Flag { long: "--profile", short: None, takes_value: true };
const F_USER: Flag = Flag { long: "--user", short: Some("-u"), takes_value: true };
const F_PASSWORD_STDIN: Flag = Flag { long: "--password-stdin", short: None, takes_value: false };
const F_KEY_PASSWORD_STDIN: Flag = Flag { long: "--key-password-stdin", short: None, takes_value: false };
const F_SAVE: Flag = Flag { long: "--save", short: None, takes_value: false };
const F_LINES: Flag = Flag { long: "--lines", short: Some("-n"), takes_value: true };

/// Positional arguments plus recognised flags (keyed by their long name).
#[derive(Default)]
struct Scanned {
    positional: Vec<String>,
    flags: Vec<(&'static str, Option<String>)>,
}

impl Scanned {
    fn has(&self, long: &str) -> bool {
        self.flags.iter().any(|(n, _)| *n == long)
    }

    fn value(&self, long: &str) -> Option<String> {
        self.flags.iter().find(|(n, _)| *n == long).and_then(|(_, v)| v.clone())
    }
}

fn scan(args: &[String], specs: &[Flag]) -> Result<Scanned, CliError> {
    let mut out = Scanned::default();
    let mut iter = args.iter();
    let mut positional_only = false;
    while let Some(arg) = iter.next() {
        if positional_only || arg == "-" || !arg.starts_with('-') {
            out.positional.push(arg.clone());
        } else if arg == "--" {
            positional_only = true;
        } else {
            let (name, inline) = match arg.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (arg.as_str(), None),
            };
            let Some(spec) = specs.iter().find(|s| s.long == name || s.short == Some(name)) else {
                return usage(format!("unknown option '{name}'"));
            };
            let value = if spec.takes_value {
                match inline.or_else(|| iter.next().cloned()) {
                    Some(v) => Some(v),
                    None => return usage(format!("option '{}' needs a value", spec.long)),
                }
            } else if inline.is_some() {
                return usage(format!("option '{}' takes no value", spec.long));
            } else {
                None
            };
            out.flags.push((spec.long, value));
        }
    }
    Ok(out)
}

fn no_positional(pos: &[String]) -> Result<(), CliError> {
    match pos.first() {
        Some(extra) => usage(format!("unexpected argument '{extra}'")),
        None => Ok(()),
    }
}

fn one(pos: Vec<String>, what: &str) -> Result<String, CliError> {
    let mut it = pos.into_iter();
    match (it.next(), it.next()) {
        (Some(a), None) => Ok(a),
        _ => usage(format!("expected exactly one {what}")),
    }
}

fn non_empty(pos: Vec<String>, what: &str) -> Result<Vec<String>, CliError> {
    if pos.is_empty() {
        return usage(format!("{what} needs at least one entry"));
    }
    Ok(pos)
}

/// Parse the full argument list (without the program name).
pub fn parse_args(args: &[String]) -> Result<Invocation, CliError> {
    // Global --socket may appear anywhere; pull it out first.
    let mut socket = None;
    let mut rest = Vec::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--socket" {
            match iter.next() {
                Some(p) => socket = Some(p.clone()),
                None => return usage("--socket needs a path"),
            }
        } else if let Some(p) = arg.strip_prefix("--socket=") {
            socket = Some(p.to_string());
        } else {
            rest.push(arg.clone());
        }
    }

    let Some((cmd, tail)) = rest.split_first() else {
        return usage("no command given");
    };

    let command = match cmd.as_str() {
        "help" | "-h" | "--help" => Command::Help,
        "version" | "-V" | "--version" => Command::Version,
        "update" => {
            let s = scan(tail, &[F_CHECK])?;
            no_positional(&s.positional)?;
            Command::UpdateCheck
        }
        "list" | "ls" => {
            no_positional(&scan(tail, &[])?.positional)?;
            Command::List
        }
        "status" => {
            let s = scan(tail, &[F_JSON])?;
            no_positional(&s.positional)?;
            Command::Status { json: s.has("--json") }
        }
        "up" => Command::Up(one(scan(tail, &[])?.positional, "profile")?),
        "down" => {
            let s = scan(tail, &[F_ALL])?;
            if s.has("--all") {
                no_positional(&s.positional)?;
                Command::Down(DownTarget::All)
            } else {
                Command::Down(DownTarget::One(one(s.positional, "profile")?))
            }
        }
        "import" => {
            let s = scan(tail, &[F_NAME])?;
            let name = s.value("--name");
            if name.as_deref().is_some_and(str::is_empty) {
                return usage("--name must not be empty");
            }
            if s.positional.is_empty() {
                return usage("import needs at least one path");
            }
            Command::Import { paths: s.positional, name }
        }
        "export" => {
            let s = scan(tail, &[F_OUTPUT])?;
            let output = s.value("--output");
            Command::Export { target: one(s.positional, "profile")?, output }
        }
        "delete" | "rm" => {
            let s = scan(tail, &[F_YES])?;
            let yes = s.has("--yes");
            Command::Delete { target: one(s.positional, "profile")?, yes }
        }
        "show" => {
            let s = scan(tail, &[F_JSON, F_SHOW_SECRETS])?;
            let json = s.has("--json");
            let show_secrets = s.has("--show-secrets");
            Command::Show { target: one(s.positional, "profile")?, json, show_secrets }
        }
        "bypass" => {
            let Some((sub, sub_tail)) = tail.split_first() else {
                return usage("bypass needs a subcommand: list, add or remove");
            };
            let s = scan(sub_tail, &[F_PROFILE])?;
            let profile = s.value("--profile");
            match sub.as_str() {
                "list" => {
                    no_positional(&s.positional)?;
                    Command::Bypass(BypassCmd::List { profile })
                }
                "add" => Command::Bypass(BypassCmd::Add { entries: non_empty(s.positional, "bypass add")?, profile }),
                "remove" | "rm" => Command::Bypass(BypassCmd::Remove { entries: non_empty(s.positional, "bypass remove")?, profile }),
                other => return usage(format!("unknown bypass subcommand '{other}'")),
            }
        }
        "settings" => {
            if tail.first().map(String::as_str) == Some("set") {
                let s = scan(&tail[1..], &[])?;
                let mut it = s.positional.into_iter();
                match (it.next(), it.next(), it.next()) {
                    (Some(key), Some(value), None) => Command::Settings(SettingsCmd::Set { key, value }),
                    _ => return usage("usage: wiremanctl settings set <key> <value>"),
                }
            } else {
                let s = scan(tail, &[F_JSON])?;
                no_positional(&s.positional)?;
                Command::Settings(SettingsCmd::Show { json: s.has("--json") })
            }
        }
        "logs" => {
            let s = scan(tail, &[F_LINES])?;
            let lines = match s.value("--lines") {
                Some(v) => v.parse::<usize>().or_else(|_| usage(format!("'{v}' is not a line count")))?,
                None => DEFAULT_LOG_LINES,
            };
            let mut it = s.positional.into_iter();
            let target = it.next();
            if it.next().is_some() {
                return usage("logs takes at most one profile");
            }
            Command::Logs { target, lines }
        }
        "login" => {
            let s = scan(tail, &[F_USER, F_PASSWORD_STDIN, F_KEY_PASSWORD_STDIN, F_SAVE])?;
            let (user, password_stdin, key_password_stdin, save) =
                (s.value("--user"), s.has("--password-stdin"), s.has("--key-password-stdin"), s.has("--save"));
            if user.is_none() && !password_stdin && !key_password_stdin {
                return usage("login needs --user, --password-stdin and/or --key-password-stdin");
            }
            Command::Login { target: one(s.positional, "profile")?, user, password_stdin, key_password_stdin, save }
        }
        other => return usage(format!("unknown command '{other}'")),
    };

    Ok(Invocation { socket, command })
}

// ---------------------------------------------------------------- helpers

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn short_id(id: &str) -> String {
    id.chars().take(8).collect()
}

fn yes_no(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

/// Tri-state override: `None` means "use the global setting".
fn tri(v: Option<bool>) -> &'static str {
    match v {
        None => "global",
        Some(true) => "on",
        Some(false) => "off",
    }
}

fn join<T: Display>(items: &[T]) -> String {
    if items.is_empty() {
        "-".into()
    } else {
        items.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
    }
}

fn opt<T: Display>(v: Option<T>) -> String {
    v.map_or_else(|| "-".into(), |x| x.to_string())
}

/// Human-readable byte count using binary units.
fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if n < 1024 {
        return format!("{n} B");
    }
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

/// Compact duration: `42s`, `3m 05s`, `2h 14m`, `4d 06h`.
fn fmt_duration(secs: u64) -> String {
    match secs {
        0..60 => format!("{secs}s"),
        60..3600 => format!("{}m {:02}s", secs / 60, secs % 60),
        3600..86400 => format!("{}h {:02}m", secs / 3600, (secs % 3600) / 60),
        _ => format!("{}d {:02}h", secs / 86400, (secs % 86400) / 3600),
    }
}

/// Left-aligned text table; the last column is not padded.
fn render_table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let widths: Vec<usize> = headers
        .iter()
        .enumerate()
        .map(|(i, h)| {
            rows.iter()
                .map(|r| r[i].chars().count())
                .chain(std::iter::once(h.chars().count()))
                .max()
                .unwrap_or(0)
        })
        .collect();
    let fmt_row = |cells: &[&str]| -> String {
        let line = cells
            .iter()
            .zip(widths.iter().copied())
            .map(|(c, w)| format!("{:<w$}", c, w = w))
            .collect::<Vec<_>>()
            .join("  ");
        format!("{}\n", line.trim_end())
    };
    let mut out = fmt_row(headers);
    for r in rows {
        let cells: Vec<&str> = r.iter().map(String::as_str).collect();
        out.push_str(&fmt_row(&cells));
    }
    out
}

/// Resolve a user query against profile summaries: exact id, then unique id
/// prefix, then unique case-insensitive name. Ambiguity is an error.
pub fn resolve<'a>(profiles: &'a [ProfileSummary], query: &str) -> Result<&'a ProfileSummary, CliError> {
    let q = query.trim();
    let not_found = || CliError::Failed(format!("no profile matches '{q}' (see: wiremanctl list)"));
    if q.is_empty() {
        return Err(not_found());
    }
    let lower = q.to_ascii_lowercase();
    if let Some(p) = profiles.iter().find(|p| p.id == lower) {
        return Ok(p);
    }
    let by_prefix: Vec<&ProfileSummary> = profiles.iter().filter(|p| p.id.starts_with(lower.as_str())).collect();
    if let Some(p) = unique(&by_prefix, q)? {
        return Ok(p);
    }
    let want = q.to_lowercase();
    let by_name: Vec<&ProfileSummary> = profiles.iter().filter(|p| p.name.to_lowercase() == want).collect();
    if let Some(p) = unique(&by_name, q)? {
        return Ok(p);
    }
    Err(not_found())
}

fn unique<'a>(matches: &[&'a ProfileSummary], query: &str) -> Result<Option<&'a ProfileSummary>, CliError> {
    match matches {
        [] => Ok(None),
        [one] => Ok(Some(one)),
        many => {
            let list = many
                .iter()
                .map(|p| format!("{} ({})", p.name, short_id(&p.id)))
                .collect::<Vec<_>>()
                .join(", ");
            Err(CliError::Failed(format!("'{query}' is ambiguous: {list}")))
        }
    }
}

fn resolve_target(c: &mut Client, query: &str) -> Result<ProfileSummary, CliError> {
    let profiles = c.list()?;
    resolve(&profiles, query).cloned()
}

fn name_of(profiles: &[ProfileSummary], id: &str) -> String {
    profiles
        .iter()
        .find(|p| p.id == id)
        .map_or_else(|| short_id(id), |p| p.name.clone())
}

fn apply_name(profiles: &mut [Profile], name: &str) {
    let total = profiles.len();
    for (i, p) in profiles.iter_mut().enumerate() {
        p.name = if total == 1 { name.to_string() } else { format!("{name} ({})", i + 1) };
    }
}

/// Add entries from `items` that are not already present. Returns how many were added.
fn bypass_add(b: &mut Bypass, items: &Bypass) -> usize {
    let mut added = 0;
    for d in &items.domains {
        if !b.domains.contains(d) {
            b.domains.push(d.clone());
            added += 1;
        }
    }
    for n in &items.networks {
        if !b.networks.contains(n) {
            b.networks.push(*n);
            added += 1;
        }
    }
    added
}

/// Remove entries listed in `items`. Returns how many were removed.
fn bypass_remove(b: &mut Bypass, items: &Bypass) -> usize {
    let before = b.domains.len() + b.networks.len();
    b.domains.retain(|d| !items.domains.contains(d));
    b.networks.retain(|n| !items.networks.contains(n));
    before - (b.domains.len() + b.networks.len())
}

fn parse_bool(v: &str) -> Result<bool, CliError> {
    match v.to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" | "1" => Ok(true),
        "false" | "no" | "off" | "0" => Ok(false),
        _ => usage(format!("'{v}' is not a boolean (use on/off)")),
    }
}

fn apply_setting(s: &mut Settings, key: &str, value: &str) -> Result<(), CliError> {
    match key {
        "kill_switch" => s.kill_switch = parse_bool(value)?,
        "allow_lan" => s.allow_lan = parse_bool(value)?,
        "allow_multiple" => s.allow_multiple = parse_bool(value)?,
        "auto_reconnect" => s.auto_reconnect = parse_bool(value)?,
        "bypass_refresh_secs" => {
            s.bypass_refresh_secs = value
                .parse()
                .or_else(|_| usage(format!("'{value}' is not a number of seconds")))?;
        }
        "openvpn_path" => {
            return usage("openvpn_path can only be set by an administrator in the service's daemon.json");
        }
        "log_level" => {
            if !LOG_LEVELS.contains(&value) {
                return usage(format!("log_level must be one of: {}", LOG_LEVELS.join(", ")));
            }
            s.log_level = value.to_string();
        }
        other => return usage(format!("unknown setting '{other}' (valid: {})", SETTING_KEYS.join(", "))),
    }
    Ok(())
}

fn confirm(prompt: &str) -> Result<bool, CliError> {
    eprint!("{prompt}");
    let _ = io::stderr().flush();
    let mut line = String::new();
    io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| CliError::Failed(format!("cannot read answer: {e}")))?;
    Ok(matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes"))
}

/// Copy of the profile with secrets replaced, for JSON output without `--show-secrets`.
fn redact(p: &Profile) -> Profile {
    let mut out = p.clone();
    match &mut out.kind {
        ProfileKind::WireGuard(wg) => {
            wg.interface.private_key = REDACTED.into();
            for peer in &mut wg.peers {
                if peer.preshared_key.is_some() {
                    peer.preshared_key = Some(REDACTED.into());
                }
            }
        }
        ProfileKind::OpenVpn(o) => {
            o.config = "<hidden; use --show-secrets or export>".into();
            if o.password.is_some() {
                o.password = Some(REDACTED.into());
            }
            if o.key_password.is_some() {
                o.key_password = Some(REDACTED.into());
            }
        }
    }
    out
}

fn bypass_line(b: &Bypass) -> String {
    format!(
        "{}; domains: {}; networks: {}",
        if b.enabled { "enabled" } else { "disabled" },
        join(&b.domains),
        join(&b.networks)
    )
}

fn print_profile(p: &Profile, show_secrets: bool) {
    let secret = |s: &str| if show_secrets { s.to_string() } else { REDACTED.to_string() };
    println!("Name:          {}", p.name);
    println!("ID:            {}", p.id);
    println!("Protocol:      {}", p.protocol());
    println!("Endpoint:      {}", opt(p.summary().endpoint));
    println!("Source:        {}", opt(p.source.as_deref()));
    println!("Created:       {} (unix seconds)", p.created);
    println!("Auto-connect:  {}", yes_no(p.options.auto_connect));
    println!("Auto-reconnect:{}", yes_no(p.options.auto_reconnect));
    println!("Kill switch:   {}", tri(p.options.kill_switch));
    println!("Allow LAN:     {}", tri(p.options.allow_lan));
    println!("MTU override:  {}", opt(p.options.mtu));
    println!("DNS override:  {}", p.options.dns_override.as_deref().map_or_else(|| "-".into(), join));
    println!("Bypass:        {}", bypass_line(&p.options.bypass));
    match &p.kind {
        ProfileKind::WireGuard(wg) => {
            println!("[Interface]");
            println!("  Addresses:   {}", join(&wg.interface.addresses));
            println!("  DNS:         {}", join(&wg.interface.dns));
            println!("  Listen port: {}", opt(wg.interface.listen_port));
            println!("  MTU:         {}", opt(wg.interface.mtu));
            println!("  Private key: {}", secret(&wg.interface.private_key));
            for (i, peer) in wg.peers.iter().enumerate() {
                println!("[Peer {}]", i + 1);
                if let Some(n) = &peer.name {
                    println!("  Name:        {n}");
                }
                println!("  Public key:  {}", peer.public_key);
                println!("  Endpoint:    {}", opt(peer.endpoint.as_deref()));
                println!("  Allowed IPs: {}", join(&peer.allowed_ips));
                println!("  Keepalive:   {}", opt(peer.persistent_keepalive));
                if let Some(psk) = &peer.preshared_key {
                    println!("  Preshared:   {}", secret(psk));
                }
            }
        }
        ProfileKind::OpenVpn(o) => {
            println!("Remotes:       {}", join(&o.remotes));
            println!("Username:      {}", opt(o.username.as_deref()));
            println!(
                "Password:      {}",
                o.password.as_deref().map_or_else(|| "not stored".to_string(), &secret)
            );
            println!(
                "Key password:  {}",
                o.key_password.as_deref().map_or_else(|| "not stored".to_string(), &secret)
            );
            println!("Needs creds:   {}", yes_no(o.needs_credentials));
            println!("Needs key pw:  {}", yes_no(o.needs_key_password));
            println!("Config:        {} bytes (use `export` for the full file)", o.config.len());
        }
    }
}

fn print_settings(s: &Settings) {
    let rows = [
        ("kill_switch", yes_no(s.kill_switch).to_string()),
        ("allow_lan", yes_no(s.allow_lan).to_string()),
        ("allow_multiple", yes_no(s.allow_multiple).to_string()),
        ("auto_reconnect", yes_no(s.auto_reconnect).to_string()),
        ("bypass_refresh_secs", s.bypass_refresh_secs.to_string()),
        ("openvpn (detected)", opt(s.openvpn_path.as_deref())),
        ("log_level", s.log_level.clone()),
        ("fallback_dns", join(&s.fallback_dns)),
        ("handshake_timeout_secs", s.handshake_timeout_secs.to_string()),
        ("bypass", bypass_line(&s.bypass)),
    ];
    for (k, v) in rows {
        println!("{k:<24} {v}");
    }
}

// ---------------------------------------------------------------- commands

fn connect(socket: Option<&str>) -> Result<Client, CliError> {
    let path = socket.map_or_else(ipc::default_socket_path, str::to_string);
    Client::connect_to(&path).map_err(|e| match e {
        ClientError::Unavailable(io) => CliError::Failed(format!("cannot reach the Wireman service at {path} ({io})\n{INSTALL_HINT}")),
        other => other.into(),
    })
}

fn cmd_list(socket: Option<&str>) -> Result<(), CliError> {
    let mut c = connect(socket)?;
    let profiles = c.list()?;
    if profiles.is_empty() {
        println!("No profiles. Import one with: wiremanctl import <file>");
        return Ok(());
    }
    let tunnels = c.status()?;
    let rows: Vec<Vec<String>> = profiles
        .iter()
        .map(|p| {
            let state = tunnels
                .iter()
                .find(|t| t.id == p.id)
                .map_or(TunnelState::Disconnected, |t| t.state);
            vec![
                short_id(&p.id),
                p.name.clone(),
                p.protocol.to_string(),
                opt(p.endpoint.as_deref()),
                state.label().to_string(),
            ]
        })
        .collect();
    print!("{}", render_table(&["ID", "NAME", "PROTOCOL", "ENDPOINT", "STATE"], &rows));
    Ok(())
}

fn cmd_status(socket: Option<&str>, json: bool) -> Result<(), CliError> {
    let mut c = connect(socket)?;
    let tunnels: Vec<TunnelStatus> = c.status()?.into_iter().filter(|t| t.state.is_active()).collect();
    if json {
        println!("{}", serde_json::to_string_pretty(&tunnels)?);
        return Ok(());
    }
    if tunnels.is_empty() {
        println!("No active tunnels.");
        return Ok(());
    }
    let profiles = c.list()?;
    let now = now_secs();
    let rows: Vec<Vec<String>> = tunnels
        .iter()
        .map(|t| {
            vec![
                short_id(&t.id),
                name_of(&profiles, &t.id),
                t.state.label().to_string(),
                t.connected_since.map_or_else(|| "-".into(), |s| fmt_duration(now.saturating_sub(s))),
                human_bytes(t.rx_bytes),
                human_bytes(t.tx_bytes),
                t.last_handshake
                    .map_or_else(|| "never".into(), |h| format!("{} ago", fmt_duration(now.saturating_sub(h)))),
            ]
        })
        .collect();
    print!(
        "{}",
        render_table(&["ID", "NAME", "STATE", "UPTIME", "RX", "TX", "HANDSHAKE"], &rows)
    );
    for t in &tunnels {
        if let Some(err) = &t.error {
            println!("{}: {err}", name_of(&profiles, &t.id));
        }
    }
    Ok(())
}

fn cmd_up(socket: Option<&str>, target: &str) -> Result<(), CliError> {
    let mut c = connect(socket)?;
    let p = resolve_target(&mut c, target)?;
    c.simple(&Request::Connect { id: p.id.clone() })?;
    println!("Connecting {}...", p.name);
    Ok(())
}

fn cmd_down(socket: Option<&str>, target: DownTarget) -> Result<(), CliError> {
    let mut c = connect(socket)?;
    match target {
        DownTarget::All => {
            c.simple(&Request::DisconnectAll)?;
            println!("Disconnected all tunnels.");
        }
        DownTarget::One(t) => {
            let p = resolve_target(&mut c, &t)?;
            c.simple(&Request::Disconnect { id: p.id.clone() })?;
            println!("Disconnecting {}...", p.name);
        }
    }
    Ok(())
}

fn cmd_import(socket: Option<&str>, paths: &[String], name: Option<&str>) -> Result<(), CliError> {
    let mut c = connect(socket)?;
    let mut profiles = Vec::new();
    for p in paths {
        let found = import::import_path(Path::new(p)).map_err(|e| CliError::Failed(format!("{p}: {e}")))?;
        profiles.extend(found);
    }
    if profiles.is_empty() {
        return Err(CliError::Failed("no profiles found in the given paths".into()));
    }
    if let Some(n) = name {
        apply_name(&mut profiles, n);
    }
    for p in profiles {
        let label = p.name.clone();
        let id = c.save(p)?;
        println!("Imported {label} ({})", short_id(&id));
    }
    Ok(())
}

fn cmd_export(socket: Option<&str>, target: &str, output: Option<&str>) -> Result<(), CliError> {
    let mut c = connect(socket)?;
    let p = resolve_target(&mut c, target)?;
    let profile = c.get(&p.id)?;
    let (_suggested, bytes) = import::export(&profile);
    match output {
        Some(path) => {
            std::fs::write(path, &bytes).map_err(|e| CliError::Failed(format!("cannot write {path}: {e}")))?;
            println!("Exported {} to {path}", p.name);
        }
        None => {
            let mut out = io::stdout().lock();
            out.write_all(&bytes)
                .and_then(|()| out.flush())
                .map_err(|e| CliError::Failed(format!("cannot write to stdout: {e}")))?;
        }
    }
    Ok(())
}

fn cmd_delete(socket: Option<&str>, target: &str, yes: bool) -> Result<(), CliError> {
    let mut c = connect(socket)?;
    let p = resolve_target(&mut c, target)?;
    if !yes && !confirm(&format!("Delete profile '{}'? [y/N] ", p.name))? {
        return Err(CliError::Failed("not deleted (pass -y to skip the prompt)".into()));
    }
    c.simple(&Request::DeleteProfile { id: p.id.clone() })?;
    println!("Deleted {}", p.name);
    Ok(())
}

fn cmd_show(socket: Option<&str>, target: &str, json: bool, show_secrets: bool) -> Result<(), CliError> {
    let mut c = connect(socket)?;
    let p = resolve_target(&mut c, target)?;
    let profile = c.get(&p.id)?;
    if json {
        let out = if show_secrets { profile } else { redact(&profile) };
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        print_profile(&profile, show_secrets);
    }
    Ok(())
}

fn print_bypass(b: &Bypass) {
    println!("State:    {}", if b.enabled { "enabled" } else { "disabled" });
    println!("Domains:  {}", join(&b.domains));
    println!("Networks: {}", join(&b.networks));
}

fn cmd_bypass(socket: Option<&str>, sub: BypassCmd) -> Result<(), CliError> {
    match sub {
        BypassCmd::List { profile } => {
            let mut c = connect(socket)?;
            match profile {
                Some(q) => {
                    let p = resolve_target(&mut c, &q)?;
                    let prof = c.get(&p.id)?;
                    print_bypass(&prof.options.bypass);
                }
                None => print_bypass(&c.settings()?.bypass),
            }
            Ok(())
        }
        BypassCmd::Add { entries, profile } => edit_bypass(socket, &entries, profile.as_deref(), true),
        BypassCmd::Remove { entries, profile } => edit_bypass(socket, &entries, profile.as_deref(), false),
    }
}

fn edit_bypass(socket: Option<&str>, entries: &[String], profile: Option<&str>, add: bool) -> Result<(), CliError> {
    let (domains, networks, bad) = Bypass::parse_entries(&entries.join(" "));
    if !bad.is_empty() {
        return Err(CliError::Failed(format!("not a domain, IP or CIDR: {}", bad.join(", "))));
    }
    let items = Bypass { domains, networks, ..Bypass::default() };
    let apply = |b: &mut Bypass| if add { bypass_add(b, &items) } else { bypass_remove(b, &items) };

    let mut c = connect(socket)?;
    let scope = match profile {
        Some(q) => {
            let p = resolve_target(&mut c, q)?;
            let mut prof = c.get(&p.id)?;
            let n = apply(&mut prof.options.bypass);
            if n > 0 {
                c.save(prof)?;
            }
            (n, format!("profile {}", p.name))
        }
        None => {
            let mut s = c.settings()?;
            let n = apply(&mut s.bypass);
            if n > 0 {
                c.simple(&Request::SetSettings { settings: s })?;
            }
            (n, "global bypass list".to_string())
        }
    };
    let (n, scope) = scope;
    let verb = if add { "Added" } else { "Removed" };
    println!("{verb} {n} entr{} ({scope})", if n == 1 { "y" } else { "ies" });
    Ok(())
}

fn cmd_settings(socket: Option<&str>, sub: SettingsCmd) -> Result<(), CliError> {
    let mut c = connect(socket)?;
    match sub {
        SettingsCmd::Show { json } => {
            let s = c.settings()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&s)?);
            } else {
                print_settings(&s);
            }
        }
        SettingsCmd::Set { key, value } => {
            let mut s = c.settings()?;
            apply_setting(&mut s, &key, &value)?;
            c.simple(&Request::SetSettings { settings: s })?;
            println!("{key} = {value}");
        }
    }
    Ok(())
}

fn cmd_logs(socket: Option<&str>, target: Option<&str>, lines: usize) -> Result<(), CliError> {
    let mut c = connect(socket)?;
    let id = target
        .map(|t| resolve_target(&mut c, t))
        .transpose()?
        .map(|p| p.id);
    for line in c.logs(id, lines)? {
        println!("{line}");
    }
    Ok(())
}

/// Read secrets from stdin: one line each, password first, then key password.
fn cmd_login(
    socket: Option<&str>,
    target: &str,
    username: Option<String>,
    password_stdin: bool,
    key_password_stdin: bool,
    save: bool,
) -> Result<(), CliError> {
    let stdin = io::stdin();
    let mut lines = stdin.lock().lines();
    let mut read = |what: &str| -> Result<Option<String>, CliError> {
        match lines.next() {
            Some(Ok(l)) => Ok(Some(l.trim_end_matches(['\r', '\n']).to_string())),
            _ => Err(CliError::Failed(format!("no {what} on stdin"))),
        }
    };
    let password = if password_stdin { read("password")? } else { None };
    let key_password = if key_password_stdin { read("key password")? } else { None };
    let mut c = connect(socket)?;
    let p = resolve_target(&mut c, target)?;
    c.simple(&Request::SetCredentials { id: p.id.clone(), username, password, key_password, save })?;
    println!("Credentials {} for {}", if save { "saved" } else { "sent" }, p.name);
    Ok(())
}

fn cmd_update_check() -> Result<(), CliError> {
    use wireman_core::update;
    match update::check() {
        Ok(Some(u)) => {
            println!("Wireman {} is available (you have {}).", u.version, update::CURRENT_VERSION);
            println!("Release notes: {}", u.notes_url);
            println!("Install it from the Wireman app, or download it from {}", update::RELEASES_URL);
            Ok(())
        }
        Ok(None) => {
            println!("Wireman {} is up to date.", update::CURRENT_VERSION);
            Ok(())
        }
        Err(e) => Err(CliError::Failed(format!("could not check for updates: {e}"))),
    }
}

fn run(inv: Invocation) -> Result<(), CliError> {
    let socket = inv.socket.as_deref();
    match inv.command {
        Command::Help => {
            print!("{HELP}");
            Ok(())
        }
        Command::Version => {
            println!("wiremanctl {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Command::UpdateCheck => cmd_update_check(),
        Command::List => cmd_list(socket),
        Command::Status { json } => cmd_status(socket, json),
        Command::Up(target) => cmd_up(socket, &target),
        Command::Down(target) => cmd_down(socket, target),
        Command::Import { paths, name } => cmd_import(socket, &paths, name.as_deref()),
        Command::Export { target, output } => cmd_export(socket, &target, output.as_deref()),
        Command::Delete { target, yes } => cmd_delete(socket, &target, yes),
        Command::Show { target, json, show_secrets } => cmd_show(socket, &target, json, show_secrets),
        Command::Bypass(sub) => cmd_bypass(socket, sub),
        Command::Settings(sub) => cmd_settings(socket, sub),
        Command::Logs { target, lines } => cmd_logs(socket, target.as_deref(), lines),
        Command::Login { target, user, password_stdin, key_password_stdin, save } => {
            cmd_login(socket, &target, user, password_stdin, key_password_stdin, save)
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    let code = match parse_args(&args).and_then(run) {
        Ok(()) => 0,
        Err(CliError::Usage(msg)) => {
            eprintln!("wiremanctl: {msg}\nRun 'wiremanctl help' for usage.");
            2
        }
        Err(CliError::Failed(msg)) => {
            eprintln!("wiremanctl: {msg}");
            1
        }
    };
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;
    use wireman_core::profile::Protocol;

    fn v(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| s.to_string()).collect()
    }

    fn cmd(args: &[&str]) -> Command {
        parse_args(&v(args)).expect("should parse").command
    }

    fn usage_err(args: &[&str]) -> bool {
        matches!(parse_args(&v(args)), Err(CliError::Usage(_)))
    }

    fn summary(id: &str, name: &str) -> ProfileSummary {
        ProfileSummary {
            id: id.into(),
            name: name.into(),
            protocol: Protocol::WireGuard,
            endpoint: None,
            auto_connect: false,
        }
    }

    #[test]
    fn parses_simple_commands() {
        assert_eq!(cmd(&["list"]), Command::List);
        assert_eq!(cmd(&["version"]), Command::Version);
        assert_eq!(cmd(&["--version"]), Command::Version);
        assert_eq!(cmd(&["update", "--check"]), Command::UpdateCheck);
        assert_eq!(cmd(&["help"]), Command::Help);
        assert_eq!(cmd(&["up", "home"]), Command::Up("home".into()));
        assert_eq!(cmd(&["down", "--all"]), Command::Down(DownTarget::All));
        assert_eq!(cmd(&["down", "work"]), Command::Down(DownTarget::One("work".into())));
    }

    #[test]
    fn parses_global_socket_anywhere() {
        let inv = parse_args(&v(&["--socket", "/tmp/a.sock", "status", "--json"])).unwrap();
        assert_eq!(inv.socket.as_deref(), Some("/tmp/a.sock"));
        assert_eq!(inv.command, Command::Status { json: true });

        let inv = parse_args(&v(&["status", "--socket=/tmp/b.sock"])).unwrap();
        assert_eq!(inv.socket.as_deref(), Some("/tmp/b.sock"));
    }

    #[test]
    fn parses_flags_and_values() {
        assert_eq!(
            cmd(&["import", "a.conf", "b.zip", "--name", "Office"]),
            Command::Import { paths: v(&["a.conf", "b.zip"]), name: Some("Office".into()) }
        );
        assert_eq!(
            cmd(&["export", "home", "-o", "home.conf"]),
            Command::Export { target: "home".into(), output: Some("home.conf".into()) }
        );
        assert_eq!(
            cmd(&["delete", "home", "-y"]),
            Command::Delete { target: "home".into(), yes: true }
        );
        assert_eq!(
            cmd(&["show", "home", "--json", "--show-secrets"]),
            Command::Show { target: "home".into(), json: true, show_secrets: true }
        );
        assert_eq!(
            cmd(&["logs", "-n", "5", "home"]),
            Command::Logs { target: Some("home".into()), lines: 5 }
        );
        assert_eq!(cmd(&["logs"]), Command::Logs { target: None, lines: DEFAULT_LOG_LINES });
        assert_eq!(
            cmd(&["import", "--", "-odd.conf"]),
            Command::Import { paths: v(&["-odd.conf"]), name: None }
        );
    }

    #[test]
    fn parses_bypass_and_settings() {
        assert_eq!(
            cmd(&["bypass", "add", "netflix.com", "10.0.0.0/8", "--profile", "Home"]),
            Command::Bypass(BypassCmd::Add {
                entries: v(&["netflix.com", "10.0.0.0/8"]),
                profile: Some("Home".into()),
            })
        );
        assert_eq!(
            cmd(&["bypass", "remove", "x.com"]),
            Command::Bypass(BypassCmd::Remove { entries: v(&["x.com"]), profile: None })
        );
        assert_eq!(cmd(&["bypass", "list"]), Command::Bypass(BypassCmd::List { profile: None }));
        assert_eq!(cmd(&["settings"]), Command::Settings(SettingsCmd::Show { json: false }));
        assert_eq!(
            cmd(&["settings", "set", "log_level", "debug"]),
            Command::Settings(SettingsCmd::Set { key: "log_level".into(), value: "debug".into() })
        );
    }

    #[test]
    fn rejects_bad_usage() {
        assert!(usage_err(&[]));
        assert!(usage_err(&["frobnicate"]));
        assert!(usage_err(&["up"]));
        assert!(usage_err(&["up", "a", "b"]));
        assert!(usage_err(&["down"]));
        assert!(usage_err(&["down", "--all", "home"]));
        assert!(usage_err(&["import"]));
        assert!(usage_err(&["import", "x", "--name"]));
        assert!(usage_err(&["import", "x", "--name="]));
        assert!(usage_err(&["status", "--bogus"]));
        assert!(usage_err(&["status", "--json=1"]));
        assert!(usage_err(&["logs", "-n", "many"]));
        assert!(usage_err(&["logs", "a", "b"]));
        assert!(usage_err(&["show", "home", "--bogus"]));
        assert!(usage_err(&["bypass"]));
        assert!(usage_err(&["bypass", "add"]));
        assert!(usage_err(&["bypass", "frob", "x"]));
        assert!(usage_err(&["settings", "set", "log_level"]));
        assert!(usage_err(&["status", "--socket"]));
    }

    #[test]
    fn resolves_profiles() {
        let profiles = vec![
            summary("aaaa1111bbbb2222", "Home"),
            summary("aaaa3333cccc4444", "Work"),
            summary("ffff0000eeee1111", "home"),
        ];
        let name = |q: &str| resolve(&profiles, q).map(|p| p.id.clone());

        // exact id
        assert_eq!(name("ffff0000eeee1111").unwrap(), "ffff0000eeee1111");
        // unique id prefix
        assert_eq!(name("ffff0").unwrap(), "ffff0000eeee1111");
        // ambiguous id prefix
        assert!(matches!(name("aaaa"), Err(CliError::Failed(m)) if m.contains("ambiguous")));
        // unique case-insensitive name
        assert_eq!(name("WORK").unwrap(), "aaaa3333cccc4444");
        // ambiguous name (Home vs home)
        assert!(matches!(name("HOME"), Err(CliError::Failed(m)) if m.contains("ambiguous")));
        // not found / empty
        assert!(matches!(name("nope"), Err(CliError::Failed(_))));
        assert!(matches!(name("   "), Err(CliError::Failed(_))));
    }

    #[test]
    fn formats_bytes() {
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(1023), "1023 B");
        assert_eq!(human_bytes(1024), "1.0 KiB");
        assert_eq!(human_bytes(1536), "1.5 KiB");
        assert_eq!(human_bytes(1024 * 1024), "1.0 MiB");
        assert_eq!(human_bytes(5 * 1024 * 1024 * 1024), "5.0 GiB");
        assert!(human_bytes(u64::MAX).ends_with("TiB"));
    }

    #[test]
    fn formats_durations() {
        assert_eq!(fmt_duration(0), "0s");
        assert_eq!(fmt_duration(59), "59s");
        assert_eq!(fmt_duration(65), "1m 05s");
        assert_eq!(fmt_duration(3600 + 120), "1h 02m");
        assert_eq!(fmt_duration(2 * 86400 + 3 * 3600), "2d 03h");
    }

    #[test]
    fn applies_import_name() {
        let mut one = vec![Profile::new("x", ProfileKind::WireGuard(Default::default()))];
        apply_name(&mut one, "Office");
        assert_eq!(one[0].name, "Office");

        let mut two = vec![
            Profile::new("a", ProfileKind::WireGuard(Default::default())),
            Profile::new("b", ProfileKind::WireGuard(Default::default())),
        ];
        apply_name(&mut two, "Office");
        assert_eq!(two[0].name, "Office (1)");
        assert_eq!(two[1].name, "Office (2)");
    }

    #[test]
    fn edits_bypass_lists() {
        let (d, n, _) = Bypass::parse_entries("netflix.com 10.0.0.0/8");
        let items = Bypass { domains: d, networks: n, ..Bypass::default() };
        let mut b = Bypass { enabled: true, ..Bypass::default() };

        assert_eq!(bypass_add(&mut b, &items), 2);
        assert_eq!(bypass_add(&mut b, &items), 0, "duplicates are not added twice");
        assert_eq!(b.domains, vec!["netflix.com"]);

        assert_eq!(bypass_remove(&mut b, &items), 2);
        assert!(b.is_empty());
        assert_eq!(bypass_remove(&mut b, &items), 0);
    }

    #[test]
    fn applies_settings() {
        let mut s = Settings::default();
        apply_setting(&mut s, "kill_switch", "on").unwrap();
        assert!(s.kill_switch);
        apply_setting(&mut s, "allow_lan", "false").unwrap();
        assert!(!s.allow_lan);
        apply_setting(&mut s, "bypass_refresh_secs", "60").unwrap();
        assert_eq!(s.bypass_refresh_secs, 60);
        assert!(matches!(apply_setting(&mut s, "openvpn_path", "/tmp/x"), Err(CliError::Usage(_))));
        assert_eq!(s.openvpn_path, None);
        apply_setting(&mut s, "log_level", "debug").unwrap();
        assert_eq!(s.log_level, "debug");

        assert!(matches!(apply_setting(&mut s, "kill_switch", "maybe"), Err(CliError::Usage(_))));
        assert!(matches!(apply_setting(&mut s, "log_level", "trace"), Err(CliError::Usage(_))));
        assert!(matches!(apply_setting(&mut s, "nonsense", "1"), Err(CliError::Usage(_))));
        assert!(matches!(apply_setting(&mut s, "bypass_refresh_secs", "-1"), Err(CliError::Usage(_))));
    }

    #[test]
    fn redacts_secrets() {
        let mut p = Profile::new("o", ProfileKind::OpenVpn(Default::default()));
        if let ProfileKind::OpenVpn(o) = &mut p.kind {
            o.config = "<key>secret</key>".into();
            o.password = Some("pw".into());
        }
        let r = redact(&p);
        match &r.kind {
            ProfileKind::OpenVpn(o) => {
                assert_eq!(o.password.as_deref(), Some(REDACTED));
                assert!(!o.config.contains("<key>"));
            }
            _ => unreachable!(),
        }
    }

    #[test]
    fn renders_table_aligned() {
        let rows = vec![vec!["abcd1234".to_string(), "Home".to_string()], vec!["ff".to_string(), "Office long".to_string()]];
        let out = render_table(&["ID", "NAME"], &rows);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines[0], "ID        NAME");
        assert_eq!(lines[1], "abcd1234  Home");
        assert_eq!(lines[2], "ff        Office long");
    }
}
