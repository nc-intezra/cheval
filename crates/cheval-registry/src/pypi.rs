//! `format = "pypi"`: Python packages from a Simple API index (PEP 503/691), as `pypi.org` serves it.
//!
//! PyPI is far too large to mirror whole (tens of TB), and its projects cannot be listed
//! by usefulness. So the selection is by rule:
//!
//! - **Which projects**: a download ranking (by default the public "Top PyPI Packages" list,
//!   fetched each run), plus `packages` and the names in `lockfiles`, minus `block` (by
//!   default the large AI/ML frameworks).
//! - **Which releases**: stable ones (unless `prereleases`), not yanked, whose files were
//!   uploaded at least `min_age_days` ago; for each client Python version the newest
//!   `keep_versions` releases it can install, as pip would choose among them on the full
//!   index. An older Python therefore keeps the last releases that still supported it. Versions pinned by a lock file
//!   (`name==version`) are always taken.
//! - **Which files**: wheels that fit the client Pythons (`python`) and platforms
//!   (`platforms`, glibc only): pure-Python wheels, CPython wheels of those versions, and
//!   stable-ABI (`abi3`) wheels. The source archive only for a release with no fitting
//!   wheel (`sdists = "fallback"`), or always (`"all"`), or never.
//!
//! This version plans and reports only (`cheval sync --dry-run`): which files the rules
//! select and how large they are. Following dependencies and writing the mirror's own index
//! come next; until then a real run refuses, so no index-less tree is ever published.
use crate::config::{PYPI_DEFAULT_BLOCK, Repo, Sdists};
use crate::engine::{Ctx, Plan, PostCheck, Want, par};
use crate::util::{Checksum, HashAlgo, glob_match, human_bytes};
use anyhow::{Context, Result, bail};
use pep440_rs::{Version, VersionSpecifiers};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::str::FromStr;
use url::Url;

/// A project name as indexes compare them (PEP 503): lower case, runs of `-_.` as one `-`.
pub fn normalize(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut sep = false;
    for c in name.trim().chars() {
        if matches!(c, '-' | '_' | '.') {
            sep = true;
        } else {
            if sep && !out.is_empty() {
                out.push('-');
            }
            sep = false;
            out.push(c.to_ascii_lowercase());
        }
    }
    out
}

/// Is this a project name an index could serve? (Also keeps names out of URL trouble.)
fn valid_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 200 && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

// ---------------------------------------------------------------- ranking

#[derive(Deserialize)]
struct Ranking {
    #[serde(default)]
    rows: Vec<RankRow>,
}
#[derive(Deserialize)]
struct RankRow {
    project: String,
}

/// Project names of a ranking, best first: the "Top PyPI Packages" JSON
/// (`{"rows":[{"project":…}]}`), or plain text with one name per line.
pub fn parse_ranking(data: &[u8]) -> Result<Vec<String>> {
    let text = String::from_utf8_lossy(data);
    let names: Vec<String> = if text.trim_start().starts_with('{') {
        let r: Ranking =
            serde_json::from_str(&text).context("not a ranking (expected {\"rows\":[{\"project\":…}]})")?;
        r.rows.into_iter().map(|r| r.project).collect()
    } else {
        text.lines().map(|l| l.split('#').next().unwrap_or("").trim().to_string()).filter(|l| !l.is_empty()).collect()
    };
    let mut seen = BTreeSet::new();
    Ok(names.iter().map(|n| normalize(n)).filter(|n| valid_name(n) && seen.insert(n.clone())).collect())
}

/// The ranking for this run. A fetched ranking is kept in the state directory: if the fetch
/// fails, or the new list is empty or less than half the last one, the last one is used, so
/// a broken or doctored list cannot quietly shrink what the mirror follows.
async fn ranking(ctx: &Ctx<'_>) -> Result<Vec<String>> {
    let repo = ctx.repo;
    if repo.ranking.as_deref() == Some("none") {
        return Ok(Vec::new());
    }
    let Some(url) = repo.pypi_ranking_url() else {
        let f = repo.ranking.clone().unwrap_or_default();
        let data = std::fs::read(&f).with_context(|| format!("ranking {f}"))?;
        let names = parse_ranking(&data).with_context(|| format!("ranking {f}"))?;
        if names.is_empty() {
            bail!("ranking {f} lists no projects");
        }
        return Ok(names);
    };
    let keep = ctx.g().state_path().join(format!("pypi-ranking-{}.json", normalize(&repo.name)));
    let last = std::fs::read(&keep).ok().and_then(|d| parse_ranking(&d).ok()).unwrap_or_default();
    let u = Url::parse(&url)?;
    if u.scheme() != "https" {
        ctx.warn(format!("ranking {url}: plain HTTP; the list decides which projects are mirrored"));
    }
    let fresh = match ctx.fetch(&u).await {
        Ok(Some((_, data))) => parse_ranking(&data).map(|n| (n, data)).map_err(|e| format!("{e:#}")),
        Ok(None) => Err("not found".to_string()),
        Err(e) => Err(format!("{e:#}")),
    };
    match fresh {
        Ok((names, data)) if !names.is_empty() && names.len() * 2 >= last.len() => {
            if !ctx.env.dry_run {
                if let Some(d) = keep.parent() {
                    std::fs::create_dir_all(d)?;
                }
                std::fs::write(&keep, data).with_context(|| format!("writing {}", keep.display()))?;
            }
            Ok(names)
        }
        Ok((names, _)) if last.is_empty() => bail!("ranking {url} lists {} projects", names.len()),
        Ok((names, _)) => {
            ctx.warn(format!(
                "ranking {url} lists {} projects, the last one {}: keeping the last one ({})",
                names.len(),
                last.len(),
                keep.display()
            ));
            Ok(last)
        }
        Err(e) if last.is_empty() => bail!("ranking {url}: {e}"),
        Err(e) => {
            ctx.warn(format!("ranking {url}: {e}; using the last one fetched ({} projects)", last.len()));
            Ok(last)
        }
    }
}

// ---------------------------------------------------------------- index pages

/// A project page of the Simple API in JSON form (PEP 691, with PEP 700 and 792 fields).
#[derive(Debug, Deserialize)]
pub struct Page {
    #[serde(default)]
    pub files: Vec<IndexFile>,
    #[serde(rename = "project-status", default)]
    pub status: Option<Status>,
}

#[derive(Debug, Deserialize)]
pub struct Status {
    #[serde(default)]
    pub status: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct IndexFile {
    pub filename: String,
    pub url: String,
    #[serde(default)]
    pub hashes: HashMap<String, String>,
    #[serde(rename = "requires-python", default)]
    pub requires_python: Option<String>,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(rename = "upload-time", default)]
    pub upload_time: Option<String>,
    /// `false`, or `true` or a reason.
    #[serde(default)]
    pub yanked: serde_json::Value,
}

impl IndexFile {
    fn is_yanked(&self) -> bool {
        !matches!(self.yanked, serde_json::Value::Null | serde_json::Value::Bool(false))
    }
}

/// What a file name says.
#[derive(Debug, Clone, PartialEq)]
pub enum Kind {
    /// Python tags, ABI tags, platform tags (each a `.`-separated set in the name).
    Wheel {
        py: Vec<String>,
        abi: Vec<String>,
        plat: Vec<String>,
    },
    Sdist,
}

/// Split a distribution file name into its version and kind. `None` for anything that is
/// neither a wheel nor a source archive (eggs, installers), or does not parse.
pub fn parse_filename(name: &str) -> Option<(Version, Kind)> {
    if let Some(stem) = name.strip_suffix(".whl") {
        // name-version(-build)?-python-abi-platform; the name has no '-' (escaped to '_').
        let parts: Vec<&str> = stem.split('-').collect();
        if parts.len() != 5 && parts.len() != 6 {
            return None;
        }
        let n = parts.len();
        let tags = |s: &str| s.split('.').map(|t| t.to_ascii_lowercase()).collect::<Vec<_>>();
        let v = Version::from_str(parts[1]).ok()?;
        return Some((v, Kind::Wheel { py: tags(parts[n - 3]), abi: tags(parts[n - 2]), plat: tags(parts[n - 1]) }));
    }
    let stem = [".tar.gz", ".zip", ".tar.bz2", ".tar.xz", ".tgz"].iter().find_map(|e| name.strip_suffix(e))?;
    // name-version; old names may hold '-', a version never does.
    let (_, v) = stem.rsplit_once('-')?;
    Some((Version::from_str(v).ok()?, Kind::Sdist))
}

/// The client side of the selection.
#[derive(Debug, Clone)]
pub struct Rules {
    /// CPython 3 minor versions the clients run, ascending.
    pub minors: Vec<u32>,
    /// Machine names as wheel platform tags end (`x86_64`, `aarch64`).
    pub machines: Vec<String>,
    pub keep: usize,
    /// Files uploaded after this (`YYYY-MM-DDTHH:MM:SS`, UTC) are too new.
    pub cutoff: String,
    pub prereleases: bool,
    pub sdists: Sdists,
}

/// The highest CPython 3 minor version considered when `python` has no upper bound. Wheels
/// decide what is taken, so a version that does not exist yet only costs a few comparisons.
const MAX_MINOR: u32 = 40;

impl Rules {
    pub fn new(repo: &Repo, now_secs: u64) -> Result<Rules> {
        let spec = repo.python.as_deref().unwrap_or(">=3.10");
        let specs = VersionSpecifiers::from_str(spec).map_err(|e| anyhow::anyhow!("python = {spec:?}: {e}"))?;
        let minors: Vec<u32> = (0..=MAX_MINOR).filter(|m| specs.contains(&Version::new([3, *m as u64]))).collect();
        if minors.is_empty() {
            bail!("python = {spec:?} matches no Python 3 version");
        }
        let mut machines: Vec<String> = repo
            .platforms
            .iter()
            .map(|p| match p.as_str() {
                "amd64" => "x86_64".to_string(),
                "arm64" => "aarch64".to_string(),
                o => o.to_string(),
            })
            .collect();
        if machines.is_empty() {
            machines.push("x86_64".into());
        }
        let age = u64::from(repo.min_age_days.unwrap_or(30)) * 86400;
        Ok(Rules {
            minors,
            machines,
            keep: repo.keep_versions.unwrap_or(3),
            cutoff: utc(now_secs.saturating_sub(age)),
            prereleases: repo.prereleases,
            sdists: repo.sdists.unwrap_or_default(),
        })
    }

    /// Can CPython 3.`minor` on one of the platforms install this wheel?
    pub fn wheel_fits(&self, py: &[String], abi: &[String], plat: &[String], minor: u32) -> bool {
        let plat_ok = plat.iter().any(|p| {
            p == "any" || (p.starts_with("manylinux") && self.machines.iter().any(|m| p.ends_with(&format!("_{m}"))))
        });
        if !plat_ok {
            return false;
        }
        // Free-threaded builds (cp313t) are a separate interpreter.
        let abi3 = abi.iter().any(|a| a == "abi3");
        let none = abi.iter().any(|a| a == "none");
        py.iter().any(|t| {
            if t == "py3" || t == "py2.py3" {
                return none;
            }
            if let Some(m) = t.strip_prefix("py3").and_then(|m| m.parse::<u32>().ok()) {
                return none && m <= minor;
            }
            if let Some(m) = t.strip_prefix("cp3").and_then(|m| m.parse::<u32>().ok()) {
                // abi3: built against 3.m, good for every later version; `none`: any ABI.
                return if abi3 || none {
                    m <= minor
                } else {
                    m == minor && abi.iter().any(|a| a == &format!("cp3{m}"))
                };
            }
            false
        })
    }
}

fn requires_ok(spec: Option<&str>, minor: u32, cache: &mut HashMap<String, Option<VersionSpecifiers>>) -> bool {
    let Some(s) = spec.map(str::trim).filter(|s| !s.is_empty()) else { return true };
    let parsed = cache.entry(s.to_string()).or_insert_with(|| VersionSpecifiers::from_str(s).ok());
    match parsed {
        // An unreadable requirement (old uploads have them) says nothing: pip ignores it too.
        None => true,
        Some(v) => v.contains(&Version::new([3, minor as u64])),
    }
}

/// What the rules take of one project, per client Python version.
#[derive(Debug, Default)]
pub struct Selection {
    /// Each file with its version and the Python minor versions it was taken for (bit `m`).
    pub picks: Vec<(IndexFile, String, u64)>,
    /// Minor versions this project publishes version-specific wheels for (bit `m`): how the
    /// newest Python in real use is recognised.
    pub cp: u64,
}

/// A selection narrowed to the Python versions that exist.
#[derive(Debug, Default)]
pub struct Taken {
    pub files: Vec<IndexFile>,
    pub versions: usize,
    pub wheels: usize,
    pub sdists: usize,
    /// Client Python versions with no installable release.
    pub uncovered: Vec<u32>,
}

impl Selection {
    /// The files taken for the given Python minor versions.
    pub fn for_minors(self, minors: &[u32]) -> Taken {
        let mask = minors.iter().fold(0u64, |a, m| a | 1 << m);
        let mut t = Taken::default();
        let mut covered = 0u64;
        let mut versions = BTreeSet::new();
        for (f, v, bits) in self.picks {
            if bits & mask == 0 {
                continue;
            }
            covered |= bits;
            versions.insert(v);
            if f.filename.ends_with(".whl") {
                t.wheels += 1;
            } else {
                t.sdists += 1;
            }
            t.files.push(f);
        }
        t.versions = versions.len();
        t.uncovered = minors.iter().copied().filter(|m| covered & (1 << m) == 0).collect();
        t
    }
}

/// Apply the rules to a project's files. `pinned`: versions a lock file names (always taken).
pub fn select(
    files: &[IndexFile],
    rules: &Rules,
    pinned: &BTreeSet<String>,
    wanted: Option<&VersionSpecifiers>,
) -> Selection {
    struct F<'a> {
        f: &'a IndexFile,
        kind: Kind,
    }
    let pins: Vec<Version> = pinned.iter().filter_map(|p| Version::from_str(p).ok()).collect();
    let mut by_version: BTreeMap<Version, Vec<F>> = BTreeMap::new();
    for f in files {
        let Some((v, kind)) = parse_filename(&f.filename) else { continue };
        let pin = pins.contains(&v);
        if !pin {
            if f.is_yanked() || (!rules.prereleases && v.any_prerelease()) {
                continue;
            }
            // No upload time (an index older than PEP 700): age unknown, taken as old.
            if f.upload_time.as_deref().is_some_and(|t| t.get(..19).unwrap_or(t) > rules.cutoff.as_str()) {
                continue;
            }
            if wanted.is_some_and(|w| !w.contains(&v)) {
                continue;
            }
        }
        by_version.entry(v).or_default().push(F { f, kind });
    }
    let mut cache = HashMap::new();
    let mut take: BTreeMap<(&Version, usize), u64> = BTreeMap::new();
    let mut sel = Selection::default();
    // Per client Python: its newest `keep` releases, as pip would see them on the full
    // index. Of each, the wheels that Python can install; with none, the source archive.
    let sdist_of = |fs: &[F]| fs.iter().position(|x| x.kind == Kind::Sdist);
    for &m in &rules.minors {
        let mut kept = 0;
        for (v, fs) in by_version.iter().rev() {
            let pin = pins.contains(v);
            if kept >= rules.keep && !pin {
                continue;
            }
            let mut fit: Vec<usize> = fs
                .iter()
                .enumerate()
                .filter(|(_, x)| match &x.kind {
                    Kind::Wheel { py, abi, plat } => {
                        rules.wheel_fits(py, abi, plat, m) && requires_ok(x.f.requires_python.as_deref(), m, &mut cache)
                    }
                    Kind::Sdist => false,
                })
                .map(|(i, _)| i)
                .collect();
            let source = sdist_of(fs).filter(|i| requires_ok(fs[*i].f.requires_python.as_deref(), m, &mut cache));
            match (rules.sdists, source) {
                (Sdists::Fallback, Some(i)) if fit.is_empty() => fit.push(i),
                (Sdists::All, Some(i)) => fit.push(i),
                _ => {}
            }
            if fit.is_empty() {
                continue;
            }
            for i in fit {
                *take.entry((v, i)).or_default() |= 1 << m;
            }
            if !pin {
                kept += 1;
            }
        }
    }
    // Version-specific wheels for the chosen platforms say which Pythons are in real use.
    for fs in by_version.values() {
        for x in fs {
            if let Kind::Wheel { py, abi, plat } = &x.kind {
                for m in py.iter().filter_map(|t| t.strip_prefix("cp3").and_then(|m| m.parse::<u32>().ok())) {
                    if m <= MAX_MINOR
                        && rules.wheel_fits(py, abi, plat, m)
                        && abi.iter().any(|a| a == &format!("cp3{m}"))
                    {
                        sel.cp |= 1 << m;
                    }
                }
            }
        }
    }
    for ((v, i), bits) in take {
        sel.picks.push((by_version[v][i].f.clone(), v.to_string(), bits));
    }
    sel
}

/// The newest Python that counts: the highest minor version for which at least a tenth of
/// the projects with version-specific wheels publish one. A Python still in beta, with
/// wheels from a few early projects, would otherwise pull the source archive of every
/// compiled package that has no wheel for it yet.
pub fn newest_python(cp_masks: &[u64], minors: &[u32]) -> u32 {
    let with: Vec<&u64> = cp_masks.iter().filter(|m| **m != 0).collect();
    minors
        .iter()
        .rev()
        .copied()
        .find(|m| with.iter().filter(|c| ***c & (1 << m) != 0).count() * 10 >= with.len().max(1))
        .unwrap_or(minors[0])
}

// ---------------------------------------------------------------- inputs

/// `name`, `name==1.2`, `name>=2,<3`: a project and, optionally, which of its versions.
fn parse_package(s: &str) -> Result<(String, Option<VersionSpecifiers>)> {
    let s = s.split(';').next().unwrap_or("").trim();
    let cut = s.find(['=', '<', '>', '!', '~', ' ']).unwrap_or(s.len());
    let name = normalize(s[..cut].split('[').next().unwrap_or(""));
    if !valid_name(&name) {
        bail!("pypi: bad package {s:?} (expected a project name, optionally with a version specifier)");
    }
    let spec = s[cut..].trim();
    let specs = if spec.is_empty() {
        None
    } else {
        Some(
            VersionSpecifiers::from_str(spec)
                .map_err(|e| anyhow::anyhow!("pypi: bad version specifier in {s:?}: {e}"))?,
        )
    };
    Ok((name, specs))
}

/// Pinned requirements (`name==version`) of a `requirements.txt` as `pip-compile`, `pip freeze`
/// or `uv export` write it. Options, hashes, markers and comments are skipped over; an
/// unpinned line names its project without a version.
pub fn read_requirements(text: &str) -> Vec<(String, Option<String>)> {
    let mut out = Vec::new();
    let joined = text.replace("\\\n", " ");
    for line in joined.lines() {
        let line = line.split(" #").next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('-') || line.contains("://") {
            continue;
        }
        let req = line.split(';').next().unwrap_or("").split(" --").next().unwrap_or("").trim();
        let cut = req.find(['=', '<', '>', '!', '~', ' ', '@']).unwrap_or(req.len());
        let name = normalize(req[..cut].split('[').next().unwrap_or(""));
        if !valid_name(&name) {
            continue;
        }
        let pin = req[cut..]
            .trim()
            .strip_prefix("==")
            .map(|v| v.trim().to_string())
            .filter(|v| !v.contains(['*', ',', ' ']) && Version::from_str(v.trim_start_matches('=')).is_ok());
        out.push((name, pin));
    }
    out
}

/// Seconds since 1970 as `YYYY-MM-DDTHH:MM:SS` (UTC), the form index upload times begin with.
pub fn utc(secs: u64) -> String {
    let (days, rem) = ((secs / 86400) as i64, secs % 86400);
    // Civil date from a day count (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}", rem / 3600, rem / 60 % 60, rem % 60)
}

// ---------------------------------------------------------------- plan

fn add(projects: &mut BTreeMap<String, Project>, name: String) -> &mut Project {
    projects.entry(name.clone()).or_insert_with(|| Project { name, pins: BTreeSet::new(), spec: None })
}

struct Project {
    name: String,
    pins: BTreeSet<String>,
    spec: Option<VersionSpecifiers>,
}

pub async fn plan(ctx: &Ctx<'_>) -> Result<Plan> {
    let repo = ctx.repo;
    if !ctx.env.dry_run {
        bail!(
            "format = \"pypi\" plans and reports only in this version: run `cheval sync --dry-run` to see what the \
             rules select and how large it is (mirroring needs the dependency walk and index writing, which come next)"
        );
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let rules = Rules::new(repo, now)?;
    let downloads = Url::parse(&repo.pypi_downloads())?;
    let block: Vec<String> = match &repo.block {
        Some(b) => b.iter().map(|p| p.to_ascii_lowercase()).collect(),
        None => PYPI_DEFAULT_BLOCK.iter().map(|s| s.to_string()).collect(),
    };
    let blocked = |n: &str| block.iter().any(|p| glob_match(p, n));

    // ---- which projects ---------------------------------------------------------------
    let ranked = ranking(ctx).await?;
    let ranked_total = ranked.len();
    let mut projects: BTreeMap<String, Project> = BTreeMap::new();
    let mut n_blocked = 0usize;
    for n in ranked.into_iter().take(repo.top.unwrap_or(usize::MAX)) {
        if blocked(&n) {
            n_blocked += 1;
        } else {
            add(&mut projects, n);
        }
    }
    let from_ranking = projects.len();
    // Named by the configuration: wanted whatever the block list says.
    for s in &repo.packages {
        let (name, spec) = parse_package(s)?;
        add(&mut projects, name).spec = spec;
    }
    for l in &repo.lockfiles {
        let text = std::fs::read_to_string(l).with_context(|| format!("{}", l.display()))?;
        let reqs = read_requirements(&text);
        if reqs.is_empty() {
            bail!("{}: no requirements found (expected lines such as name==1.2.3)", l.display());
        }
        for (name, pin) in reqs {
            let p = add(&mut projects, name);
            if let Some(v) = pin {
                p.pins.insert(v);
            }
        }
    }
    if projects.is_empty() {
        bail!("nothing selected: the ranking is empty or blocked entirely, and no packages or lock files are set");
    }
    ctx.info(format!(
        "{} projects: {from_ranking} from the ranking ({ranked_total} listed, {n_blocked} blocked), {} named; \
         Python 3.{}{}, {}, newest {} releases at least {} days old",
        projects.len(),
        projects.len() - from_ranking,
        rules.minors[0],
        if rules.minors.len() > 1 { "+" } else { "" },
        rules.machines.join("/"),
        rules.keep,
        repo.min_age_days.unwrap_or(30),
    ));

    // ---- their index pages ------------------------------------------------------------
    let total = projects.len();
    let done = std::sync::atomic::AtomicUsize::new(0);
    let (rules_ref, done_ref) = (&rules, &done);
    let results = par(projects.into_values().collect(), ctx.parallel(), |p: Project| async move {
        let r = async {
            let url = ctx.url(&format!("{}/", p.name))?;
            let Some((staged, data)) = ctx.fetch(&url).await? else { return Ok(None) };
            let _ = tokio::fs::remove_file(&staged).await;
            let page: Page = serde_json::from_slice(&data)
                .with_context(|| format!("{url}: not a JSON project page (does the index serve PEP 691?)"))?;
            let quarantined = page.status.as_ref().and_then(|s| s.status.as_deref()) == Some("quarantined");
            let sel = if quarantined {
                Selection::default()
            } else {
                select(&page.files, rules_ref, &p.pins, p.spec.as_ref())
            };
            Ok::<_, anyhow::Error>(Some((sel, quarantined)))
        }
        .await;
        let n = done_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        if n % 1000 == 0 && n < total {
            ctx.info(format!("{n} of {total} project pages read"));
        }
        (p.name, r)
    })
    .await;
    if ctx.cancelled() {
        bail!("cancelled");
    }

    // ---- what the rules take ----------------------------------------------------------
    let mut plan = Plan::default();
    let (mut missing, mut quarantined, mut empty, mut outside, mut errors) =
        (Vec::new(), Vec::new(), 0usize, 0usize, Vec::new());
    let (mut n_proj, mut n_ver, mut n_whl, mut n_sdist, mut whl_bytes, mut sdist_bytes) = (0usize, 0, 0, 0, 0u64, 0u64);
    let mut sizes: Vec<(u64, String, usize)> = Vec::new();
    let mut sdist_only: Vec<String> = Vec::new();
    let mut uncovered: BTreeMap<u32, usize> = BTreeMap::new();
    let mut results = results;
    results.sort_by(|a, b| a.0.cmp(&b.0));
    let cp: Vec<u64> = results.iter().filter_map(|(_, r)| r.as_ref().ok()?.as_ref().map(|(s, _)| s.cp)).collect();
    let newest = newest_python(&cp, &rules.minors);
    let minors: Vec<u32> = rules.minors.iter().copied().filter(|m| *m <= newest).collect();
    ctx.info(format!(
        "client Pythons: 3.{} to 3.{newest} (the newest with wheels from at least a tenth of compiled projects)",
        minors[0]
    ));
    for (name, r) in results {
        let (sel, q) = match r {
            Ok(Some(x)) => x,
            Ok(None) => {
                missing.push(name);
                continue;
            }
            Err(e) => {
                errors.push(format!("{name}: {e:#}"));
                continue;
            }
        };
        if q {
            quarantined.push(name);
            continue;
        }
        let sel = sel.for_minors(&minors);
        if sel.files.is_empty() {
            empty += 1;
            continue;
        }
        let mut bytes = 0u64;
        let mut taken = 0usize;
        for f in &sel.files {
            let Ok(url) = Url::parse(&f.url) else { continue };
            let sum = f.hashes.get("sha256").filter(|h| h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()));
            // Files live where `downloads` says; anything else has no place in the mirror,
            // and a file without a SHA-256 cannot be checked.
            let (true, Some(sum)) = (crate::http::url_within(&url, &downloads), sum) else {
                outside += 1;
                continue;
            };
            let size = f.size.unwrap_or(0);
            if f.filename.ends_with(".whl") {
                whl_bytes += size;
            } else {
                sdist_bytes += size;
            }
            bytes += size;
            taken += 1;
            plan.want(Want {
                dest: ctx.local(&url)?,
                url,
                size: f.size,
                sum: Some(Checksum { algo: HashAlgo::Sha256, hex: sum.to_ascii_lowercase() }),
                post: PostCheck::None,
                label: f.filename.clone(),
            });
        }
        if taken == 0 {
            empty += 1;
            continue;
        }
        n_proj += 1;
        n_ver += sel.versions;
        n_whl += sel.wheels;
        n_sdist += sel.sdists;
        if sel.wheels == 0 {
            sdist_only.push(name.clone());
        }
        for m in sel.uncovered {
            *uncovered.entry(m).or_default() += 1;
        }
        sizes.push((bytes, name, taken));
    }
    if !errors.is_empty() {
        for e in errors.iter().take(10) {
            ctx.warn(e.clone());
        }
        bail!("{} of {total} project pages could not be read; no report", errors.len());
    }

    // ---- the report -------------------------------------------------------------------
    sizes.sort_by(|a, b| b.cmp(a));
    ctx.info(format!(
        "selected: {n_proj} projects, {n_ver} releases, {} files: {n_whl} wheels ({}), {n_sdist} source archives ({})",
        n_whl + n_sdist,
        human_bytes(whl_bytes),
        human_bytes(sdist_bytes)
    ));
    let all = whl_bytes + sdist_bytes;
    for share in [10usize, 100, 1000] {
        if sizes.len() > share {
            let part: u64 = sizes.iter().take(share).map(|s| s.0).sum();
            ctx.info(format!(
                "the {share} largest projects hold {} ({}%)",
                human_bytes(part),
                (part * 100).checked_div(all).unwrap_or(0)
            ));
        }
    }
    let top: Vec<String> =
        sizes.iter().take(15).map(|(b, n, f)| format!("{n} {} ({f} files)", human_bytes(*b))).collect();
    if !top.is_empty() {
        ctx.info(format!("largest: {}", top.join(", ")));
    }
    let list = |v: &[String]| {
        let shown: Vec<&str> = v.iter().take(12).map(|s| s.as_str()).collect();
        format!(
            "{}{}",
            shown.join(", "),
            if v.len() > shown.len() { format!(", … ({} in all)", v.len()) } else { String::new() }
        )
    };
    if !sdist_only.is_empty() {
        ctx.info(format!(
            "{} projects come as source archives only (clients build them): {}",
            sdist_only.len(),
            list(&sdist_only)
        ));
    }
    for (m, n) in &uncovered {
        ctx.info(format!("Python 3.{m}: {n} of the selected projects have no release it can install"));
    }
    if empty > 0 {
        ctx.info(format!(
            "{empty} projects have no file that passes the rules (too new, yanked, or for other platforms)"
        ));
    }
    if !missing.is_empty() {
        ctx.warn(format!("{} projects are not in the index (removed or renamed): {}", missing.len(), list(&missing)));
    }
    if !quarantined.is_empty() {
        ctx.warn(format!(
            "{} projects are quarantined upstream and skipped: {}",
            quarantined.len(),
            list(&quarantined)
        ));
    }
    if outside > 0 {
        ctx.warn(format!("{outside} files are outside `downloads` ({downloads}) or have no SHA-256, and are left out"));
    }
    plan.summary = format!("{n_proj} projects, {} files, {} in all", n_whl + n_sdist, human_bytes(all));
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(minors: &[u32], keep: usize, sdists: Sdists) -> Rules {
        Rules {
            minors: minors.to_vec(),
            machines: vec!["x86_64".into()],
            keep,
            cutoff: "2026-11-13T00:00:00".into(),
            prereleases: false,
            sdists,
        }
    }

    fn file(name: &str, rp: Option<&str>, when: &str) -> IndexFile {
        IndexFile {
            filename: name.into(),
            url: format!("https://files.pythonhosted.org/packages/aa/bb/cc/{name}"),
            hashes: HashMap::from([("sha256".to_string(), "0".repeat(64))]),
            requires_python: rp.map(String::from),
            size: Some(10),
            upload_time: Some(format!("{when}T00:00:00.000000Z")),
            yanked: serde_json::Value::Bool(false),
        }
    }

    fn names(s: &Taken) -> Vec<&str> {
        let mut v: Vec<&str> = s.files.iter().map(|f| f.filename.as_str()).collect();
        v.sort();
        v
    }

    /// Select, for exactly the rules' Python versions.
    fn pick(files: &[IndexFile], r: &Rules, pins: &BTreeSet<String>, spec: Option<&VersionSpecifiers>) -> Taken {
        select(files, r, pins, spec).for_minors(&r.minors)
    }

    #[test]
    fn names_and_filenames() {
        assert_eq!(normalize("Typing_Extensions"), "typing-extensions");
        assert_eq!(normalize("zope.interface"), "zope-interface");
        assert_eq!(normalize("a-_-b"), "a-b");
        assert!(!valid_name("../x") && !valid_name("") && valid_name("a-b2"));
        let (v, k) = parse_filename("numpy-2.2.6-cp310-cp310-manylinux_2_17_x86_64.manylinux2014_x86_64.whl").unwrap();
        assert_eq!(v.to_string(), "2.2.6");
        assert_eq!(
            k,
            Kind::Wheel {
                py: vec!["cp310".into()],
                abi: vec!["cp310".into()],
                plat: vec!["manylinux_2_17_x86_64".into(), "manylinux2014_x86_64".into()]
            }
        );
        assert!(matches!(parse_filename("six-1.17.0-py2.py3-none-any.whl"), Some((_, Kind::Wheel { .. }))));
        assert!(matches!(parse_filename("x-1.0-1-py3-none-any.whl"), Some((_, Kind::Wheel { .. }))));
        let (v, k) = parse_filename("python-dateutil-2.9.0.post0.tar.gz").unwrap();
        assert_eq!((v.to_string().as_str(), k), ("2.9.0.post0", Kind::Sdist));
        assert!(parse_filename("x-1.0.win32.exe").is_none() && parse_filename("x-1.0-py3.egg").is_none());
        assert!(parse_filename("x-notaversion.tar.gz").is_none());
    }

    #[test]
    fn wheel_tags() {
        let r = rules(&[10, 11, 12], 3, Sdists::Fallback);
        let t = |s: &str| s.split('.').map(String::from).collect::<Vec<_>>();
        let fits = |py: &str, abi: &str, plat: &str, m: u32| r.wheel_fits(&t(py), &t(abi), &t(plat), m);
        assert!(fits("py3", "none", "any", 10));
        assert!(fits("py2.py3", "none", "any", 12));
        assert!(!fits("py2", "none", "any", 10));
        assert!(fits("cp311", "cp311", "manylinux_2_28_x86_64", 11));
        assert!(!fits("cp311", "cp311", "manylinux_2_28_x86_64", 12));
        assert!(fits("cp38", "abi3", "manylinux2014_x86_64", 12), "stable ABI serves later versions");
        assert!(!fits("cp312", "abi3", "manylinux2014_x86_64", 10));
        assert!(!fits("cp313", "cp313t", "manylinux_2_28_x86_64", 13), "free-threaded");
        assert!(!fits("cp311", "cp311", "manylinux_2_28_aarch64", 11));
        assert!(!fits("cp311", "cp311", "musllinux_1_2_x86_64", 11));
        assert!(!fits("cp311", "cp311", "win_amd64", 11) && !fits("cp311", "cp311", "macosx_11_0_arm64", 11));
        assert!(!fits("pp310", "pypy310_pp73", "manylinux_2_28_x86_64", 10));
        assert!(fits("py310", "none", "any", 11) && !fits("py311", "none", "any", 10));
    }

    #[test]
    fn python_and_platform_settings() {
        let repo: Repo = toml::from_str("name = \"p\"\nformat = \"pypi\"\nurl = \"https://pypi.org/simple/\"").unwrap();
        let r = Rules::new(&repo, 1_797_120_000).unwrap(); // 2026-12-13
        assert_eq!((r.minors[0], *r.minors.last().unwrap(), r.keep), (10, MAX_MINOR, 3));
        assert_eq!(r.machines, ["x86_64"]);
        assert!(r.cutoff.starts_with("2026-11-13T"), "{}", r.cutoff);
        let repo: Repo = toml::from_str(
            "name = \"p\"\nformat = \"pypi\"\nurl = \"https://h/\"\npython = \">=3.9,<3.12\"\nplatforms = [\"amd64\", \"arm64\"]\nmin_age_days = 0",
        )
        .unwrap();
        let r = Rules::new(&repo, 86400 * 365).unwrap();
        assert_eq!(r.minors, [9, 10, 11]);
        assert_eq!(r.machines, ["x86_64", "aarch64"]);
        assert_eq!(utc(0), "1970-01-01T00:00:00");
        assert_eq!(utc(951_782_400), "2000-02-29T00:00:00");
    }

    #[test]
    fn newest_releases_per_python() {
        // Like numpy: the newest releases dropped Python 3.10, which keeps its last ones.
        let mut files = Vec::new();
        for (v, pys, rp) in [
            ("2.0.0", vec![10, 11, 12], ">=3.9"),
            ("2.1.0", vec![10, 11, 12], ">=3.10"),
            ("2.2.0", vec![10, 11, 12], ">=3.10"),
            ("2.3.0", vec![11, 12], ">=3.11"),
            ("2.4.0", vec![11, 12], ">=3.11"),
        ] {
            for p in pys {
                files.push(file(&format!("np-{v}-cp3{p}-cp3{p}-manylinux_2_28_x86_64.whl"), Some(rp), "2026-01-01"));
                files.push(file(&format!("np-{v}-cp3{p}-cp3{p}-win_amd64.whl"), Some(rp), "2026-01-01"));
            }
            files.push(file(&format!("np-{v}.tar.gz"), Some(rp), "2026-01-01"));
        }
        files.push(file("np-2.5.0rc1-cp312-cp312-manylinux_2_28_x86_64.whl", None, "2026-01-01"));
        files.push(file("np-2.4.1-cp312-cp312-manylinux_2_28_x86_64.whl", None, "2026-12-01")); // too new
        let s = pick(&files, &rules(&[10, 11, 12], 2, Sdists::Fallback), &BTreeSet::new(), None);
        assert_eq!(
            names(&s),
            [
                "np-2.1.0-cp310-cp310-manylinux_2_28_x86_64.whl",
                "np-2.2.0-cp310-cp310-manylinux_2_28_x86_64.whl",
                "np-2.3.0-cp311-cp311-manylinux_2_28_x86_64.whl",
                "np-2.3.0-cp312-cp312-manylinux_2_28_x86_64.whl",
                "np-2.4.0-cp311-cp311-manylinux_2_28_x86_64.whl",
                "np-2.4.0-cp312-cp312-manylinux_2_28_x86_64.whl",
            ]
        );
        assert_eq!((s.versions, s.wheels, s.sdists), (4, 6, 0));
        assert!(s.uncovered.is_empty());

        // A pinned version comes along whatever its age or rank; `all` adds the sources.
        let pins = BTreeSet::from(["2.0.0".to_string()]);
        let s = pick(&files, &rules(&[12], 1, Sdists::All), &pins, None);
        assert_eq!(
            names(&s),
            [
                "np-2.0.0-cp312-cp312-manylinux_2_28_x86_64.whl",
                "np-2.0.0.tar.gz",
                "np-2.4.0-cp312-cp312-manylinux_2_28_x86_64.whl",
                "np-2.4.0.tar.gz"
            ]
        );
        // A version specifier narrows what is considered.
        let spec = VersionSpecifiers::from_str("<2.3").unwrap();
        let s = pick(&files, &rules(&[12], 1, Sdists::Never), &BTreeSet::new(), Some(&spec));
        assert_eq!(names(&s), ["np-2.2.0-cp312-cp312-manylinux_2_28_x86_64.whl"]);
    }

    #[test]
    fn source_archives_only_where_no_wheel_fits() {
        let files = vec![
            file("pure-1.0-py3-none-any.whl", None, "2026-01-01"),
            file("pure-1.0.tar.gz", None, "2026-01-01"),
            // 1.1 has wheels for 3.12 only: 3.10 builds it from source.
            file("pure-1.1-cp312-cp312-manylinux_2_28_x86_64.whl", None, "2026-02-01"),
            file("pure-1.1.tar.gz", None, "2026-02-01"),
            // 1.2 is source only.
            file("pure-1.2.tar.gz", Some(">=3.12"), "2026-03-01"),
        ];
        let s = pick(&files, &rules(&[10, 12], 1, Sdists::Fallback), &BTreeSet::new(), None);
        // Newest release per Python, as pip would pick: 1.2 (source) for 3.12, 1.1 (source) for 3.10.
        assert_eq!(names(&s), ["pure-1.1.tar.gz", "pure-1.2.tar.gz"]);
        let s = pick(&files, &rules(&[12], 2, Sdists::Fallback), &BTreeSet::new(), None);
        assert_eq!(names(&s), ["pure-1.1-cp312-cp312-manylinux_2_28_x86_64.whl", "pure-1.2.tar.gz"]);
        let s = pick(&files, &rules(&[10, 12], 1, Sdists::Never), &BTreeSet::new(), None);
        assert_eq!(names(&s), ["pure-1.0-py3-none-any.whl", "pure-1.1-cp312-cp312-manylinux_2_28_x86_64.whl"]);
        // Yanked files and windows-only projects leave a Python uncovered.
        let mut y = file("w-1.0-cp310-cp310-win_amd64.whl", None, "2026-01-01");
        let s = pick(std::slice::from_ref(&y), &rules(&[10], 3, Sdists::Fallback), &BTreeSet::new(), None);
        assert!(s.files.is_empty() && s.uncovered == [10]);
        y = file("w-1.0-py3-none-any.whl", None, "2026-01-01");
        y.yanked = serde_json::Value::String("broken".into());
        assert!(pick(&[y], &rules(&[10], 3, Sdists::Fallback), &BTreeSet::new(), None).files.is_empty());
    }

    #[test]
    fn the_newest_python_is_the_one_projects_build_for() {
        // 20 compiled projects build for 3.10 to 3.13; two early ones also for 3.14.
        let mut masks = vec![0b1111 << 10; 18];
        masks.extend([0b11111 << 10; 2]);
        masks.extend([0u64; 50]); // pure-Python projects say nothing
        let all: Vec<u32> = (10..=MAX_MINOR).collect();
        assert_eq!(newest_python(&masks, &all), 14, "2 of 20 is a tenth");
        masks.truncate(19);
        assert_eq!(newest_python(&masks, &all), 13);
        assert_eq!(newest_python(&masks, &[10, 11]), 11, "an upper bound in `python` wins");
        assert_eq!(newest_python(&[0, 0], &all), 10, "nothing compiled: every Python gets the same files");

        // Without a wheel for 3.14 yet, the source archive is taken for 3.14 only.
        let files = vec![
            file("c-1.0-cp313-cp313-manylinux_2_28_x86_64.whl", None, "2026-01-01"),
            file("c-1.0-cp313-cp313t-manylinux_2_28_x86_64.whl", None, "2026-01-01"),
            file("c-1.0.tar.gz", None, "2026-01-01"),
        ];
        let r = rules(&[13, 14], 3, Sdists::Fallback);
        let s = select(&files, &r, &BTreeSet::new(), None);
        assert_eq!(s.cp, 1 << 13);
        assert_eq!(
            names(&select(&files, &r, &BTreeSet::new(), None).for_minors(&[13])),
            ["c-1.0-cp313-cp313-manylinux_2_28_x86_64.whl"]
        );
        assert_eq!(names(&s.for_minors(&[13, 14])), ["c-1.0-cp313-cp313-manylinux_2_28_x86_64.whl", "c-1.0.tar.gz"]);
    }

    #[test]
    fn rankings_packages_and_requirements() {
        let json = br#"{"last_update":"2026-12-01 06:58:41","rows":[{"download_count":9,"project":"boto3"},{"download_count":8,"project":"Typing_Extensions"},{"download_count":7,"project":"boto3"},{"download_count":1,"project":"../evil"}]}"#;
        assert_eq!(parse_ranking(json).unwrap(), ["boto3", "typing-extensions"]);
        assert_eq!(parse_ranking(b"# mine\nrequests\n\nNumPy  # arrays\n").unwrap(), ["requests", "numpy"]);
        assert!(parse_ranking(b"{\"rows\": 3}").is_err());

        let (n, s) = parse_package("NumPy>=2,<3").unwrap();
        assert_eq!(n, "numpy");
        assert!(s.unwrap().contains(&Version::from_str("2.2").unwrap()));
        assert!(parse_package("requests").unwrap().1.is_none());
        assert!(parse_package("bad/name").is_err() && parse_package("x>>1").is_err());

        let req = "# generated\n--index-url https://pypi.org/simple\nrequests==2.32.3 \\\n    --hash=sha256:abc\ncharset-normalizer==3.4.0 ; python_version >= \"3.7\"\nurllib3[socks]>=2\n-e .\nPyYAML==6.0.2  # via x\ngit+https://example.com/x.git\n";
        assert_eq!(
            read_requirements(req),
            [
                ("requests".to_string(), Some("2.32.3".to_string())),
                ("charset-normalizer".to_string(), Some("3.4.0".to_string())),
                ("urllib3".to_string(), None),
                ("pyyaml".to_string(), Some("6.0.2".to_string())),
            ]
        );
    }
}
