//! Where the herd finds a relay: the herd's half of the seed list
//! (docs/remote-protocol.md §12), which until now lived only in the three
//! clients. Same document, same channels, same key as [`crate::notice`] —
//! `frontend/src/relays.ts` is the reference implementation of the walk and
//! this is deliberately its shape.
//!
//! The list is how the herd finds the mesh, never how it trusts what it finds:
//! payload trust stays in the tunnel secret (§1), so the worst a bent list can
//! do is send the herd somewhere that refuses to carry.

use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tracing::{info, warn};

/// §12.1 channel 1. Compiled in, so it needs no signature check — it is inside
/// the signed binary — and no network. The same file `ohttpcore`'s
/// `shipped_seed_verifies` keeps honest, included rather than copied so the
/// two cannot drift.
const BUILTIN: &str = include_str!("../../resources/seed.json");

/// Channels 2 and 3, the same repo twice: the SPA's own origin, then GitHub's
/// raw host — the one that survives losing the `aiherd.dev` domain, since
/// nothing on that path resolves it. Both are walked and the higher `seq`
/// wins, as [`crate::notice`] does for its own document.
const CHANNELS: [&str; 2] = [
    "https://web.aiherd.dev/seed.json",
    "https://raw.githubusercontent.com/aiherd-dev/web/main/seed.json",
];

/// Overridable for the same reason as `AIHERD_PROXY_CONFIG`, and one the
/// clients do not need: a rig on a LAN address is off the loopback collapse,
/// so without this its herd would fetch the real channels. Comma-separated;
/// empty means no fetch at all.
fn channels() -> Vec<String> {
    if !matches!(aih_swarm::selected(), Ok(None)) {
        return vec![];
    }
    match std::env::var("AIHERD_SEED_CHANNELS") {
        Ok(v) => v
            .split(',')
            .map(str::trim)
            .filter(|u| !u.is_empty())
            .map(str::to_string)
            .collect(),
        Err(_) => CHANNELS.iter().map(|u| u.to_string()).collect(),
    }
}

/// Each normal walk and its signed-seed recovery stage is bounded: every
/// candidate costs a full dial timeout before the next is tried. Same normal
/// walk cap as `relays.ts`.
const MAX_CANDIDATES: usize = 8;

const TIMEOUT: Duration = Duration::from_secs(10);

/// The signed document, exactly as §12.1 spells it: `relays` travels as the
/// bytes that were signed, verified first and parsed second.
#[derive(Deserialize, Serialize, Clone)]
struct Doc {
    seq: u64,
    relays: String,
    sig: String,
}

/// One node, the §10 node-doc pair — `/v1/proxies` answers the same shape.
/// `ip` is for clients that dial it with SNI from the url; the herd has no use
/// for it.
#[derive(Deserialize)]
struct Entry {
    url: String,
}

/// What a refresh leaves behind for the next launch, beside `proxy.json` so
/// `AIHERD_PROXY_CONFIG` moves it too and a test rig never reads the real one.
#[derive(Serialize, Deserialize, Default)]
struct Cache {
    /// The last document that verified, kept whole: a cached list is a file on
    /// disk like any other, and one that verified once proves nothing now.
    doc: Option<Doc>,
    /// `wss://` candidate hints. Admitted swarms cache up to eight proved
    /// `/v3/peers` contacts; legacy mode learns `/v1/proxies` membership.
    /// Every admitted candidate is checked again before traffic uses it.
    members: Vec<String>,
    /// The client half's `lastGood` (RelayDirectory.swift): the relay that last
    /// answered `aih ssh` or `aih connection`, dialled first next time.
    #[serde(default)]
    client_last_good: Option<String>,
}

/// Which saved list a run reads and writes.
///
/// A relay reached because the debug override pointed there teaches nothing
/// about the mesh — it is whatever the operator is testing against, quite
/// possibly a single node on a laptop — so what it says about membership is
/// kept out of the real list. And one debug relay's mesh is not another's, so
/// `Debug` carries the address it was pointed at (`tunnel::relay_slug`) and
/// each gets its own file, the same key the identity lock uses. Switch the
/// override off and the real list is exactly as the last real session left it,
/// with nothing to unlearn.
#[derive(Clone, PartialEq, Debug)]
pub enum Mode {
    Seed,
    Debug(String),
}

/// Base path shared by the gateway configuration and its adjacent seed cache.
pub fn base_config_path() -> PathBuf {
    // Overridable so a test run doesn't mint a credential into the real
    // app-support directory, and so two herds can hold separate secrets.
    if let Ok(p) = std::env::var("AIHERD_PROXY_CONFIG") {
        return PathBuf::from(p);
    }
    aih_platform::root(aih_platform::Root::Config).join("proxy.json")
}

pub fn cache_path(mode: &Mode) -> PathBuf {
    let base = if cfg!(target_os = "macos") || std::env::var_os("AIHERD_PROXY_CONFIG").is_some() {
        base_config_path()
    } else {
        aih_platform::root(aih_platform::Root::Cache).join("proxy.json")
    };
    match aih_swarm::selected() {
        Ok(Some(swarm)) => return base.with_file_name(format!("seeds-swarm-{}.json", swarm.id)),
        Err(_) => return base.with_file_name("seeds-invalid-swarm.json"),
        Ok(None) => {}
    }
    match mode {
        Mode::Seed => base.with_file_name("seeds.json"),
        Mode::Debug(slug) => base.with_file_name(format!("seeds-debug-{slug}.json")),
    }
}

fn verified(doc: &Doc) -> bool {
    aih_ohttp::unhex(&doc.sig).is_some_and(|sig| {
        aih_ohttp::seed::verify_seed(doc.seq, doc.relays.as_bytes(), &sig).is_ok()
    })
}

fn load_cache(mode: &Mode) -> Cache {
    let mut c: Cache = std::fs::read_to_string(cache_path(mode))
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();
    // Re-verified on the way in, exactly as `notice::cached` does.
    if c.doc.as_ref().is_some_and(|d| !verified(d)) {
        warn!(path = %cache_path(mode).display(), "cached seed list failed its signature — ignored");
        c.doc = None;
    }
    c
}

fn save_cache(mode: &Mode, c: &Cache) {
    let path = cache_path(mode);
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Ok(json) = serde_json::to_string_pretty(c) {
        let _ = std::fs::write(&path, json);
    }
}

// Background seed discovery can finish alongside a membership refresh or a
// client's last-good update. Merge under a short lock, never across network IO.
static CACHE_WRITE: Mutex<()> = Mutex::new(());

#[cfg(test)]
pub(crate) static TEST_ENV: Mutex<()> = Mutex::new(());

fn update_cache(mode: &Mode, update: impl FnOnce(&mut Cache) -> bool) {
    let _guard = CACHE_WRITE.lock().unwrap_or_else(|e| e.into_inner());
    let mut cache = load_cache(mode);
    if update(&mut cache) {
        save_cache(mode, &cache);
    }
}

fn merge_refresh(mode: &Mode, fresh: Cache) {
    update_cache(mode, |cache| {
        let mut changed = false;
        if !fresh.members.is_empty() && fresh.members != cache.members {
            cache.members = fresh.members;
            changed = true;
        }
        if let Some(doc) = fresh.doc {
            if doc.seq > cache.doc.as_ref().map_or(0, |d| d.seq) {
                cache.doc = Some(doc);
                changed = true;
            }
        }
        changed
    });
}

/// The seed and node documents name relays the way a *client* reaches them;
/// the herd dials the websocket on the same host. The inverse of the
/// `wss→https` replace in `ohttp.rs`, and of `relays.ts`'s own `ws→http`.
fn to_ws(url: &str) -> String {
    let u = url.trim_end_matches('/');
    if let Some(rest) = u.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = u.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        u.to_string()
    }
}

/// The inverse: a node or seed url as a *client* dials it.
fn to_http(url: &str) -> String {
    let u = url.trim_end_matches('/');
    if let Some(rest) = u.strip_prefix("wss://") {
        format!("https://{rest}")
    } else if let Some(rest) = u.strip_prefix("ws://") {
        format!("http://{rest}")
    } else {
        u.to_string()
    }
}

/// §12.2's walk for a client on this machine (`aih ssh`, `aih connection`):
/// what answered last, the link's own relay, live membership, then the seed
/// list, as http(s) bases. Collapses to the link alone on loopback, so a test
/// rig never walks to the production relay the builtin list names.
pub fn client_candidates(link: Option<&str>) -> Vec<String> {
    match aih_swarm::selected() {
        Ok(Some(swarm)) => return swarm_candidates(swarm, link, &Mode::Seed, true),
        Err(e) => {
            warn!(%e, "invalid initial swarm");
            return vec![];
        }
        Ok(None) => {}
    }
    let link = link
        .filter(|l| !l.is_empty())
        .map(|l| l.trim_end_matches('/').to_string());
    if let Some(l) = &link {
        if loopback(l) {
            return vec![l.clone()];
        }
    }
    let cache = load_cache(&Mode::Seed);
    let builtin = builtin();
    let seeds = match &cache.doc {
        Some(d) if d.seq > builtin.seq => d.relays.clone(),
        _ => builtin.relays,
    };
    let mut out: Vec<String> = Vec::new();
    for u in cache
        .client_last_good
        .iter()
        .cloned()
        .chain(link)
        .chain(cache.members.iter().map(|m| to_http(m)))
        .chain(bases(&seeds).iter().map(|b| to_http(b)))
    {
        if loopback(&u) || out.contains(&u) {
            continue;
        }
        out.push(u);
        if out.len() >= MAX_CANDIDATES {
            break;
        }
    }
    out
}

/// Recovery after cached membership is exhausted must not let a full stale
/// cache crowd signed replacement seeds out of the bounded normal walk.
pub fn client_seed_candidates(link: &str) -> Vec<String> {
    if loopback(link) || !matches!(aih_swarm::selected(), Ok(None)) {
        return Vec::new();
    }
    let cache = load_cache(&Mode::Seed);
    let builtin = builtin();
    let doc = cache.doc.filter(|d| d.seq > builtin.seq).unwrap_or(builtin);
    bases(&doc.relays)
        .into_iter()
        .filter(|b| !loopback(b))
        .map(|b| to_http(&b))
        .take(MAX_CANDIDATES)
        .collect()
}

/// A relay answered a client: it goes first next time.
pub fn mark_client_good(base: &str) {
    if base.is_empty() || !allowed(base) {
        return;
    }
    update_cache(&Mode::Seed, |c| {
        if c.client_last_good.as_deref() == Some(base) {
            return false;
        }
        c.client_last_good = Some(base.to_string());
        true
    });
}

/// In an explicitly selected swarm, loopback is valid and production defaults
/// are absent. Invalid selection must never silently select the public swarm.
fn allowed(url: &str) -> bool {
    match aih_swarm::selected() {
        Ok(Some(swarm)) => swarm.endpoint(url).is_ok(),
        Ok(None) => !loopback(url),
        Err(_) => false,
    }
}

fn swarm_candidates(
    swarm: &aih_swarm::bootstrap::Swarm,
    last: Option<&str>,
    mode: &Mode,
    client: bool,
) -> Vec<String> {
    match crate::org_relay::configured(swarm) {
        Ok(Some(origin)) => return vec![if client { origin } else { to_ws(&origin) }],
        Err(e) => {
            warn!(%e, "cannot load private relay origin");
            return vec![];
        }
        Ok(None) => {}
    }
    let cache = load_cache(mode);
    let mut out = Vec::new();
    let good = if client {
        cache.client_last_good.as_deref()
    } else {
        None
    };
    let pinned: Vec<String> = swarm
        .genesis
        .bootstrap
        .iter()
        .filter_map(|b| swarm.endpoint(b).ok())
        .collect();
    for raw in good
        .into_iter()
        .chain(last)
        .chain(cache.members.iter().map(String::as_str))
        .chain(swarm.genesis.bootstrap.iter().map(String::as_str))
    {
        let Ok(base) = swarm.endpoint(raw) else {
            continue;
        };
        if swarm.pinned() && !pinned.contains(&base) {
            continue;
        }
        let base = if client { base } else { to_ws(&base) };
        if !out.contains(&base) {
            out.push(base);
        }
        if out.len() == MAX_CANDIDATES {
            break;
        }
    }
    out
}

/// The same list `relays.ts` calls LOCAL. A walk that starts from one of these
/// is a test rig, and the builtin list names a production relay.
const LOCAL: [&str; 4] = ["localhost", "127.0.0.1", "::1", "[::1]"];

pub fn loopback(url: &str) -> bool {
    let auth = crate::access_link::relay_host(url);
    // Trim the path: `relay_host` only strips the scheme, and a candidate can
    // arrive with one.
    let auth = auth.split('/').next().unwrap_or(auth);
    let host = match auth.rsplit_once(':') {
        // A bare IPv6 authority has colons of its own; only a numeric tail is
        // a port.
        Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => h,
        _ => auth,
    };
    host.is_empty() || LOCAL.contains(&host)
}

/// A document's `relays` payload as dialable bases. Signature checking is the
/// caller's: the builtin needs none, anything off a disk or a wire needs one.
fn bases(relays: &str) -> Vec<String> {
    serde_json::from_str::<Vec<Entry>>(relays)
        .unwrap_or_default()
        .into_iter()
        .map(|e| to_ws(&e.url))
        .filter(|u| u.starts_with("ws"))
        .collect()
}

/// The builtin document. Verified only by being inside the binary.
fn builtin() -> Doc {
    serde_json::from_str::<Doc>(BUILTIN).unwrap_or_else(|e| {
        // Unreachable in a shipped build — the file is compiled in and
        // ohttpcore's test parses it — but a panic here would take the herd
        // down over a list it can walk without.
        warn!(%e, "builtin seed list did not parse");
        Doc {
            seq: 0,
            relays: "[]".into(),
            sig: String::new(),
        }
    })
}

/// §12.2's candidate order, best information first: whatever held a tunnel
/// last, then the live membership, then the seed list — cached if it outranks
/// the builtin, builtin otherwise. After the eight normal candidates, include
/// up to eight signed seeds so stale membership cannot hide recovery routes.
///
/// Collapses to `last_good` alone when that is loopback. Unlike `proxy.json`
/// the builtin list cannot be pointed elsewhere by an env var, so this is the
/// only thing standing between a test rig and the production relay it names.
pub fn candidates(last_good: Option<&str>, mode: &Mode) -> Vec<String> {
    match aih_swarm::selected() {
        Ok(Some(swarm)) => return swarm_candidates(swarm, last_good, mode, false),
        Err(e) => {
            warn!(%e, "invalid initial swarm");
            return vec![];
        }
        Ok(None) => {}
    }
    let last_good = last_good.filter(|u| !u.is_empty()).map(to_ws);
    if let Some(u) = &last_good {
        if loopback(u) {
            return vec![u.clone()];
        }
    }
    let cache = load_cache(mode);
    let builtin = builtin();
    let seeds = match cache.doc {
        Some(d) if d.seq > builtin.seq => d.relays,
        _ => builtin.relays,
    };
    let seeds: Vec<_> = bases(&seeds)
        .into_iter()
        .filter(|u| !loopback(u))
        .take(MAX_CANDIDATES)
        .collect();

    let mut out: Vec<String> = Vec::new();
    for u in last_good
        .into_iter()
        .chain(cache.members)
        .chain(seeds.iter().cloned())
    {
        if loopback(&u) || out.contains(&u) {
            continue;
        }
        out.push(u);
        if out.len() >= MAX_CANDIDATES {
            break;
        }
    }
    for seed in seeds {
        if !out.contains(&seed) {
            out.push(seed);
        }
    }
    out
}

/// A relay just held a tunnel: refresh the membership from it and the seed
/// list from its channels. Background only — §12.2 is explicit that a seed
/// fetch on the dial path is the latency regression this repo measures
/// elsewhere — and a no-op on loopback, the `markGood` rule in `relays.ts`.
pub async fn refresh(via: String, mode: Mode) {
    if !allowed(&via) {
        return;
    }
    if admitted() {
        repair(&via, &mode).await;
    } else {
        let _ = tokio::task::spawn_blocking(move || refresh_blocking(&via, &mode)).await;
    }
}

/// The same refresh for a caller with no runtime — the CLI, from a thread.
pub fn refresh_blocking(via: &str, mode: &Mode) {
    if !allowed(via) {
        return;
    }
    if admitted() {
        let _ = crate::relay_recovery::run(repair(via, mode));
        return;
    }
    let agent = crate::tailnet::relay_agent()
        .redirects(0)
        .timeout(TIMEOUT)
        .build();
    let mut fresh = Cache::default();
    let mut changed = refresh_members(&agent, via, &mut fresh);
    fresh.doc = load_cache(mode).doc;
    changed |= refresh_seeds(&agent, &mut fresh);
    if changed {
        merge_refresh(mode, fresh);
    }
}

/// Discover replacement seeds even when every known relay is down. The
/// caller spawns this alongside the dial loop, never before the first dial.
pub async fn refresh_channels() {
    let _ = tokio::task::spawn_blocking(refresh_channels_blocking).await;
}

pub fn refresh_channels_blocking() {
    if !matches!(aih_swarm::selected(), Ok(None)) {
        return;
    }
    let mode = Mode::Seed;
    let agent = ureq::AgentBuilder::new()
        .tls_config(crate::client::tls_config())
        .timeout(TIMEOUT)
        .build();
    let mut fresh = Cache {
        doc: load_cache(&mode).doc,
        ..Cache::default()
    };
    if refresh_seeds(&agent, &mut fresh) {
        merge_refresh(&mode, fresh);
    }
}

pub(crate) fn admitted() -> bool {
    aih_swarm::selected()
        .ok()
        .flatten()
        .is_some_and(|s| s.genesis.version == 2)
}

/// A shared, cancellable campaign for background and exhausted-path discovery.
/// Waiters include gate contention in their deadline and reuse recent results.
/// Failure throttling prevents many Dials/attachment workers from flooding seeds.
pub(crate) async fn repair(via: &str, mode: &Mode) -> bool {
    if !admitted() || !allowed(via) {
        return false;
    }
    tokio::time::timeout(Duration::from_secs(16), refresh_admitted(via, mode))
        .await
        .unwrap_or(false)
}

#[derive(Default)]
struct Refresh {
    finished: Option<std::time::Instant>,
    usable: bool,
    next_seed: usize,
}

/// Rotate the remaining slots: dead early seeds must not permanently hide a
/// reachable later seed or cached contact. The triggering path is always first.
fn repair_seeds(via: String, pool: &[String], offset: usize) -> (Vec<String>, usize) {
    let mut seeds = vec![via];
    let mut scanned = 0;
    for i in 0..pool.len() {
        scanned += 1;
        let origin = &pool[(offset + i) % pool.len()];
        if !seeds.contains(origin) {
            seeds.push(origin.clone());
        }
        if seeds.len() == 4 {
            break;
        }
    }
    let next = if pool.is_empty() {
        0
    } else {
        (offset + scanned) % pool.len()
    };
    (seeds, next)
}

async fn refresh_admitted(via: &str, mode: &Mode) -> bool {
    static REFRESH: tokio::sync::Mutex<Refresh> = tokio::sync::Mutex::const_new(Refresh {
        finished: None,
        usable: false,
        next_seed: 0,
    });
    let mut campaign = REFRESH.lock().await;
    if campaign
        .finished
        .is_some_and(|t| t.elapsed() < Duration::from_secs(10))
    {
        return campaign.usable;
    }
    let Ok(Some(swarm)) = aih_swarm::selected() else {
        return false;
    };
    let cache = load_cache(mode);
    let mut pool = Vec::new();
    for raw in swarm.genesis.bootstrap.iter().chain(cache.members.iter()) {
        let Ok(origin) = swarm.endpoint(raw) else {
            continue;
        };
        if !pool.contains(&origin) {
            pool.push(origin);
        }
    }
    let (seeds, next_seed) = repair_seeds(swarm.endpoint(via).unwrap(), &pool, campaign.next_seed);
    campaign.next_seed = next_seed;
    // Cancellation still consumes a throttled attempt; it cannot leave the
    // gate locked or permit another immediate unbounded sequence of campaigns.
    campaign.finished = Some(std::time::Instant::now());
    campaign.usable = false;
    let found = crate::relay_admission::discover(&seeds).await;
    campaign.finished = Some(std::time::Instant::now());
    let Ok(found) = found else { return false };
    let members: Vec<_> = found
        .peers
        .into_iter()
        .filter(|p| p.drain_until.is_none())
        .map(|p| to_ws(&p.contact.origin))
        .collect();
    if members.is_empty() {
        return false;
    }
    let _guard = CACHE_WRITE.lock().unwrap();
    let mut cache = load_cache(mode);
    if cache.members != members {
        info!(n = members.len(), requests = found.requests, %via, "admitted relay contacts refreshed");
        cache.members = members;
        save_cache(mode, &cache);
    }
    campaign.usable = true;
    true
}

fn fetch<T: serde::de::DeserializeOwned>(agent: &ureq::Agent, url: &str) -> Option<T> {
    agent
        .get(url)
        .call()
        .ok()
        .and_then(|r| r.into_string().ok())
        .and_then(|b| serde_json::from_str(&b).ok())
}

/// §2.4's membership, from the node that just proved itself live. A lone relay
/// with no mesh 404s, which is not a failure — the seed list still stands.
fn refresh_members(agent: &ureq::Agent, via: &str, cache: &mut Cache) -> bool {
    if crate::relay_admission::check_blocking(via, aih_swarm::admission::Role::Directory).is_err() {
        return false;
    }
    let base = via
        .trim_end_matches('/')
        .replacen("wss://", "https://", 1)
        .replacen("ws://", "http://", 1);
    let Ok(response) = agent.get(&format!("{base}/v1/proxies")).call() else {
        return false;
    };
    let expected = match aih_swarm::selected() {
        Ok(s) => s.map(|s| s.id.as_str()),
        Err(_) => return false,
    };
    if response.header("x-aih-swarm") != expected {
        return false;
    }
    let Some(rows) = response
        .into_string()
        .ok()
        .and_then(|b| serde_json::from_str::<Vec<Entry>>(&b).ok())
    else {
        return false;
    };
    let members: Vec<String> = rows
        .into_iter()
        .map(|e| to_ws(&e.url))
        .filter(|u| u.starts_with("ws") && allowed(u))
        .collect();
    if members.is_empty() || members == cache.members {
        return false;
    }
    info!(n = members.len(), %via, "relay membership refreshed");
    cache.members = members;
    true
}

/// Both channels, verified against the key baked into ohttpcore, higher `seq`
/// wins and never a lower one than we already hold — a stale mirror can lag,
/// it cannot roll anyone back. Anything that fails is simply not a candidate.
fn refresh_seeds(agent: &ureq::Agent, cache: &mut Cache) -> bool {
    // The signed document is the same document either way — only membership is
    // mode-specific — but it rides the cache it was fetched into, so each file
    // stands on its own and neither has to exist for the other to work.
    let floor = cache.doc.as_ref().map_or(0, |d| d.seq).max(builtin().seq);
    refresh_seeds_above(agent, cache, floor)
}

fn refresh_seeds_above(agent: &ureq::Agent, cache: &mut Cache, floor: u64) -> bool {
    let mut best: Option<Doc> = None;
    for url in channels() {
        let Some(doc) = fetch::<Doc>(agent, &url) else {
            continue;
        };
        if doc.seq <= floor || best.as_ref().is_some_and(|b| doc.seq <= b.seq) {
            continue;
        }
        if !verified(&doc) {
            warn!(%url, seq = doc.seq, "seed list failed its signature — ignored");
            continue;
        }
        if bases(&doc.relays).is_empty() {
            continue;
        }
        best = Some(doc);
    }
    let Some(doc) = best else { return false };
    info!(
        seq = doc.seq,
        n = bases(&doc.relays).len(),
        "seed list refreshed"
    );
    cache.doc = Some(doc);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pinned_swarm_dials_only_its_bootstrap() {
        let swarm = aih_swarm::bootstrap::Swarm::from_bytes(
            &serde_json::to_vec(&serde_json::json!({
                "version": 3, "name": "seed-test", "local_only": true,
                "bootstrap": ["http://127.0.0.1:17871"], "auth": "tailnet",
                "relay_keys": ["3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29"]
            }))
            .unwrap(),
        )
        .unwrap();
        let out = swarm_candidates(&swarm, Some("http://127.0.0.9:1"), &Mode::Seed, true);
        assert_eq!(out, vec!["http://127.0.0.1:17871".to_string()]);
    }

    #[test]
    fn bounded_repair_campaigns_eventually_visit_later_seeds() {
        let pool: Vec<_> = (0..32)
            .map(|i| format!("http://127.0.0.1:{}", 12000 + i))
            .collect();
        let mut seen = std::collections::HashSet::new();
        let mut cursor = 0;
        for _ in 0..12 {
            let (seeds, next) = repair_seeds(pool[0].clone(), &pool, cursor);
            assert_eq!(seeds[0], pool[0]);
            assert!(seeds.len() <= 4);
            assert_eq!(
                seeds.iter().collect::<std::collections::HashSet<_>>().len(),
                seeds.len()
            );
            seen.extend(seeds);
            cursor = next;
        }
        assert!(pool.iter().all(|p| seen.contains(p)));
        assert_eq!(
            repair_seeds(pool[0].clone(), &[], cursor),
            (vec![pool[0].clone()], 0)
        );
        // A shrinking cache cannot make an old rotation cursor invalid.
        let (seeds, next) = repair_seeds(pool[0].clone(), &pool[..2], 31);
        assert_eq!(seeds.len(), 2);
        assert!(next < 2);
    }

    /// The herd-side twin of ohttpcore's `shipped_seed_verifies`: the file we
    /// compile in must yield something this end can actually dial.
    #[test]
    fn the_builtin_list_yields_a_dialable_relay() {
        let d = builtin();
        assert!(d.seq >= 1);
        let urls = bases(&d.relays);
        assert!(!urls.is_empty(), "builtin seed list is empty");
        // The document names relays the client way; the herd dials wss.
        assert!(urls.iter().all(|u| u.starts_with("wss://")), "{urls:?}");
    }

    #[test]
    fn scheme_flips_to_the_websocket_side() {
        assert_eq!(to_ws("https://r.example/"), "wss://r.example");
        assert_eq!(to_ws("http://127.0.0.1:8787"), "ws://127.0.0.1:8787");
        // Already a websocket base (proxy.json's own url) passes through.
        assert_eq!(to_ws("wss://r.example"), "wss://r.example");
    }

    #[test]
    fn loopback_is_recognised_through_every_spelling() {
        for u in [
            "ws://127.0.0.1:19901",
            "https://localhost",
            "wss://[::1]:8787/",
            "http://localhost:3000/x",
        ] {
            assert!(loopback(u), "{u}");
        }
        for u in ["wss://oci01.aiherd.dev", "ws://192.168.1.4:19821"] {
            assert!(!loopback(u), "{u}");
        }
    }

    /// The guard that keeps a test rig off production: the builtin list is
    /// compiled in, so no env var can point it elsewhere — the collapse is the
    /// only thing between a rig's restore path and the real relay.
    #[test]
    fn a_loopback_last_good_collapses_the_walk() {
        assert_eq!(
            candidates(Some("ws://127.0.0.1:19901"), &Mode::Seed),
            vec!["ws://127.0.0.1:19901".to_string()]
        );
    }

    #[test]
    fn a_full_stale_herd_membership_still_reaches_signed_seeds() {
        let _g = TEST_ENV.lock().unwrap_or_else(|e| e.into_inner());
        let dir =
            std::env::temp_dir().join(format!("aih-herd-seed-recovery-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("AIHERD_PROXY_CONFIG", dir.join("proxy.json"));
        let members: Vec<_> = (0..16)
            .map(|i| format!("wss://retired{i}.example"))
            .collect();
        save_cache(
            &Mode::Seed,
            &Cache {
                doc: Some(builtin()),
                members: members.clone(),
                ..Cache::default()
            },
        );
        let walk = candidates(Some("wss://last.example"), &Mode::Seed);
        let seeds = bases(&builtin().relays);
        assert_eq!(walk[0], "wss://last.example");
        assert_eq!(&walk[1..MAX_CANDIDATES], &members[..MAX_CANDIDATES - 1]);
        assert!(seeds.iter().all(|seed| walk.contains(seed)), "{walk:?}");
        assert!(walk.len() <= 2 * MAX_CANDIDATES);
        assert_eq!(
            candidates(Some("ws://127.0.0.1:19901"), &Mode::Seed),
            vec!["ws://127.0.0.1:19901"]
        );
        std::env::remove_var("AIHERD_PROXY_CONFIG");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Every saved list is its own file, keyed the way the identity lock is
    /// keyed: the real one, and one per relay the override has been pointed at.
    /// What a debug session learned from whatever it was pointed at must never
    /// turn up in the walk the real sessions trust, and one debug relay's mesh
    /// is not another's.
    #[test]
    fn each_debug_relay_keeps_its_own_list_and_none_of_them_is_the_real_one() {
        let _g = TEST_ENV.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("aih-seedmode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("AIHERD_PROXY_CONFIG", dir.join("proxy.json"));

        let a = Mode::Debug(crate::access_link::relay_slug("ws://192.168.1.26:19821"));
        let b = Mode::Debug(crate::access_link::relay_slug("ws://192.168.1.26:19822"));
        assert_eq!(
            cache_path(&a).file_name().unwrap().to_str().unwrap(),
            "seeds-debug-192.168.1.26-19821.json"
        );
        assert_ne!(cache_path(&a), cache_path(&b));
        assert_ne!(cache_path(&a), cache_path(&Mode::Seed));

        // A debug session caches a sibling it met on its own debug relay.
        save_cache(
            &a,
            &Cache {
                doc: None,
                members: vec!["wss://only-in-debug-a.example".into()],
                client_last_good: None,
            },
        );
        assert_eq!(
            load_cache(&a).members,
            vec!["wss://only-in-debug-a.example".to_string()]
        );
        // The other debug relay never heard of it, and neither did the real
        // list — which is what the real walk reads.
        assert!(load_cache(&b).members.is_empty());
        assert!(load_cache(&Mode::Seed).members.is_empty());
        assert!(!candidates(None, &Mode::Seed)
            .iter()
            .any(|u| u.contains("only-in-debug")));

        std::env::remove_var("AIHERD_PROXY_CONFIG");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A cached list is re-verified on the way in, so one that was edited on
    /// disk is dropped and the builtin stands.
    #[test]
    fn a_forged_cache_is_dropped() {
        let d = builtin();
        assert!(verified(&d), "the shipped document must verify");
        let bent = Doc {
            relays: r#"[{"url":"https://evil.example"}]"#.into(),
            ..d.clone()
        };
        assert!(!verified(&bent));
        // And a lower seq never displaces what we hold: the floor is the
        // higher of the cache and the builtin.
        let cache = Cache {
            doc: Some(Doc { seq: 9, ..d }),
            members: vec![],
            client_last_good: None,
        };
        let floor = cache.doc.as_ref().map_or(0, |x| x.seq).max(builtin().seq);
        assert_eq!(floor, 9);
    }

    #[test]
    fn seed_channels_work_without_a_live_relay_and_reject_forgery() {
        use std::io::{Read, Write};
        let _g = TEST_ENV.lock().unwrap_or_else(|e| e.into_inner());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut forged = builtin();
            forged.seq += 100;
            for body in [serde_json::to_string(&forged).unwrap(), BUILTIN.to_string()] {
                let (mut socket, _) = listener.accept().unwrap();
                socket.set_read_timeout(Some(TIMEOUT)).unwrap();
                let mut request = [0; 4096];
                assert!(socket.read(&mut request).unwrap() > 0);
                write!(
                    socket,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .unwrap();
            }
        });
        std::env::set_var(
            "AIHERD_SEED_CHANNELS",
            format!("http://{addr}/forged,http://{addr}/valid"),
        );
        let agent = ureq::AgentBuilder::new().timeout(TIMEOUT).build();
        let mut cache = Cache::default();
        // Model an older binary's floor, using the shipped signature rather
        // than weakening verification or needing the private signing key.
        assert!(refresh_seeds_above(&agent, &mut cache, 0));
        assert_eq!(cache.doc.as_ref().unwrap().seq, builtin().seq);
        assert!(verified(cache.doc.as_ref().unwrap()));
        assert!(cache.members.is_empty(), "no relay was contacted");
        std::env::remove_var("AIHERD_SEED_CHANNELS");
        server.join().unwrap();
    }

    #[test]
    fn seed_refresh_preserves_membership_and_client_updates() {
        let _g = TEST_ENV.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("aih-seed-merge-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("AIHERD_PROXY_CONFIG", dir.join("proxy.json"));
        save_cache(
            &Mode::Seed,
            &Cache {
                members: vec!["wss://member.example".into()],
                client_last_good: Some("https://client.example".into()),
                ..Cache::default()
            },
        );
        merge_refresh(
            &Mode::Seed,
            Cache {
                doc: Some(builtin()),
                ..Cache::default()
            },
        );
        let cache = load_cache(&Mode::Seed);
        assert_eq!(cache.members, vec!["wss://member.example"]);
        assert_eq!(
            cache.client_last_good.as_deref(),
            Some("https://client.example")
        );
        assert!(verified(cache.doc.as_ref().unwrap()));
        // A membership refresh begun before the seed fetch cannot erase it.
        merge_refresh(
            &Mode::Seed,
            Cache {
                members: vec!["wss://new-member.example".into()],
                ..Cache::default()
            },
        );
        let cache = load_cache(&Mode::Seed);
        assert!(verified(cache.doc.as_ref().unwrap()));
        assert_eq!(cache.members, vec!["wss://new-member.example"]);
        assert_eq!(
            cache.client_last_good.as_deref(),
            Some("https://client.example")
        );
        std::env::remove_var("AIHERD_PROXY_CONFIG");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The client walk: the link first on a fresh machine, the builtin relay
    /// behind it; whatever answered last moves to the front; a loopback link
    /// stands alone.
    #[test]
    fn a_client_walks_link_then_seeds_and_remembers_what_answered() {
        let _g = TEST_ENV.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("aih-seed-client-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("AIHERD_PROXY_CONFIG", dir.join("proxy.json"));
        let _ = std::fs::remove_file(cache_path(&Mode::Seed));

        let c = client_candidates(Some("https://link.example"));
        assert_eq!(c[0], "https://link.example");
        assert!(c[1..].iter().all(|u| u.starts_with("https://")), "{c:?}");
        assert!(c.len() >= 2, "the builtin list contributes nothing: {c:?}");

        mark_client_good(&c[1]);
        let again = client_candidates(Some("https://link.example"));
        assert_eq!(again[0], c[1]);
        assert_eq!(again[1], "https://link.example");
        assert_eq!(again.len(), c.len());

        assert_eq!(
            client_candidates(Some("http://127.0.0.1:19811")),
            vec!["http://127.0.0.1:19811"]
        );
        mark_client_good("http://127.0.0.1:19811");
        assert_eq!(client_candidates(Some("https://link.example"))[0], c[1]);

        std::env::remove_var("AIHERD_PROXY_CONFIG");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
