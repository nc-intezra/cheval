//! Configuration file model (TOML).
use anyhow::{Context, Result, bail};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use url::Url;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum VerifyMode {
    /// Fail unless a valid signature from the configured keyring is present.
    Require,
    /// Verify when a keyring is configured, warn otherwise.
    #[default]
    Auto,
    /// Never verify signatures (checksums are still enforced).
    Off,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum CleanMode {
    Off,
    /// Only report what would be removed.
    Report,
    #[default]
    Delete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum Recheck {
    /// Trust files already present when their size matches.
    #[default]
    Size,
    /// Re-hash every file already present (slow, finds silent corruption).
    Hash,
}

fn d_threads() -> usize {
    16
}
fn d_per_host() -> usize {
    8
}
fn d_repo_parallel() -> usize {
    4
}
fn d_retries() -> u32 {
    5
}
fn d_retry_delay() -> u64 {
    1000
}
fn d_connect() -> u64 {
    30
}
fn d_stall() -> u64 {
    60
}
fn d_ua() -> String {
    format!("cheval/{}", env!("CARGO_PKG_VERSION"))
}
fn d_arch() -> Vec<String> {
    vec!["amd64".into()]
}
fn d_true() -> bool {
    true
}
fn d_clean_pct() -> u8 {
    40
}
fn d_byhash_days() -> u64 {
    3
}
fn d_components() -> Vec<String> {
    vec!["main".into()]
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Global {
    /// Root directory; `mirror/`, `staging/`, `state/`, `snapshots/` live below it.
    pub base_path: PathBuf,
    pub mirror_path: Option<PathBuf>,
    pub staging_path: Option<PathBuf>,
    pub state_path: Option<PathBuf>,
    pub snapshot_path: Option<PathBuf>,
    /// Total simultaneous downloads.
    #[serde(default = "d_threads")]
    pub threads: usize,
    /// Simultaneous downloads per upstream host.
    #[serde(default = "d_per_host")]
    pub per_host: usize,
    /// Repositories processed in parallel.
    #[serde(default = "d_repo_parallel")]
    pub repo_parallel: usize,
    #[serde(default = "d_retries")]
    pub retries: u32,
    /// First retry delay in milliseconds; doubles on every attempt (max 30 s).
    #[serde(default = "d_retry_delay")]
    pub retry_delay_ms: u64,
    #[serde(default = "d_connect")]
    pub connect_timeout_secs: u64,
    /// Abort a transfer when no data arrives for this long.
    #[serde(default = "d_stall")]
    pub stall_timeout_secs: u64,
    /// Overall download rate limit, e.g. "20M" (bytes per second).
    pub rate_limit: Option<String>,
    /// `"apt"` impersonates apt's own user agent for picky servers.
    #[serde(default = "d_ua")]
    pub user_agent: String,
    /// Explicit proxy URL. Otherwise http_proxy/https_proxy/no_proxy are honoured.
    pub proxy: Option<String>,
    /// Extra PEM CA bundle to trust (TLS-intercepting proxies, private CAs).
    pub ca_bundle: Option<PathBuf>,
    #[serde(default = "d_arch")]
    pub architectures: Vec<String>,
    #[serde(default)]
    pub verify: VerifyMode,
    #[serde(default)]
    pub clean: CleanMode,
    #[serde(default)]
    pub recheck: Recheck,
    /// Refuse to clean when more than this share of files would be deleted.
    #[serde(default = "d_clean_pct")]
    pub clean_max_percent: u8,
    /// Keep superseded by-hash index files for this many days.
    #[serde(default = "d_byhash_days")]
    pub by_hash_keep_days: u64,
    #[serde(default = "d_true")]
    pub check_valid_until: bool,
    #[serde(default)]
    pub source: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Auth {
    pub username: Option<String>,
    pub password: Option<String>,
    /// Environment variable holding the password or token.
    pub password_env: Option<String>,
    /// File holding the password or token (first line).
    pub password_file: Option<PathBuf>,
    /// Bearer token (literal). Prefer `password_env`/`password_file` + `bearer = true`.
    pub bearer_token: Option<String>,
    /// Send the secret from password_env/password_file as a Bearer token.
    #[serde(default)]
    pub bearer: bool,
    /// Extra request headers, sent only to the repository's own origin.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// PEM file with client certificate and private key (mutual TLS).
    pub client_cert: Option<PathBuf>,
}

/// What kind of repository a `[[repo]]` entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    /// Debian/Ubuntu: `dists/` and `pool/`.
    #[default]
    Apt,
    /// yum/dnf: `repodata/repomd.xml` and the packages it lists.
    Rpm,
    /// A folder of files listed in a checksum file (installer ISOs and the like).
    Files,
    /// Rust crates from a sparse cargo index (crates.io): `index.crates.io` + `static.crates.io`.
    Crates,
    /// Go modules from a module proxy (`proxy.golang.org`).
    Go,
    /// Maven artifacts from a Maven 2 layout repository (`repo.maven.apache.org/maven2`).
    Maven,
    /// Python packages from a Simple API index (`pypi.org/simple`), chosen by a download
    /// ranking and filtered by Python version, platform and release age.
    Pypi,
}

/// `pypi`: when source archives are taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Sdists {
    /// Only for a release with no wheel that fits the chosen Pythons and platforms.
    #[default]
    Fallback,
    /// For every release taken.
    All,
    Never,
}

/// `pypi`: the public list of the most-downloaded projects (`ranking = "top-pypi-packages"`).
pub const TOP_PYPI_PACKAGES: &str = "https://hugovk.dev/top-pypi-packages/top-pypi-packages.min.json";

/// `pypi`: projects left out unless `block` says otherwise: the large AI/ML frameworks and
/// their GPU runtimes, which are hundreds of GB between them.
pub const PYPI_DEFAULT_BLOCK: &[&str] = &[
    "torch",
    "torchvision",
    "torchaudio",
    "tensorflow",
    "tensorflow-*",
    "tf-nightly*",
    "nvidia-*",
    "jax",
    "jaxlib",
    "triton",
    "tensorrt*",
    "cupy-cuda*",
    "onnxruntime-gpu",
    "paddlepaddle*",
    "mxnet*",
];

impl Format {
    /// Package registries: a selection of packages, not a whole repository.
    pub fn is_registry(self) -> bool {
        matches!(self, Format::Crates | Format::Go | Format::Maven | Format::Pypi)
    }
}

impl std::fmt::Display for Format {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Format::Apt => "apt",
            Format::Rpm => "rpm",
            Format::Files => "files",
            Format::Crates => "crates",
            Format::Go => "go",
            Format::Maven => "maven",
            Format::Pypi => "pypi",
        })
    }
}

/// One concrete repository of an `rpm` or `files` entry, with its template filled in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// `9/BaseOS/x86_64`: the values that were filled in, for messages.
    pub label: String,
    pub url: Url,
    /// Local directory of this repository (below mirror_path).
    pub dir: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Repo {
    pub name: String,
    /// `apt` (default), `rpm` or `files`.
    #[serde(default)]
    pub format: Format,
    /// For `rpm` and `files` it may hold `{release}`, `{repo}` and `{arch}`, filled in from
    /// `releases`, `repos` and `arches`: one repository per combination.
    pub url: String,
    /// Suites/codenames (`bookworm`, `noble-updates`). A value ending in `/`
    /// (for example `./`) denotes a flat repository directory. APT only.
    #[serde(default)]
    pub suites: Vec<String>,
    /// `rpm`/`files`: values for `{release}` in `url`.
    #[serde(default)]
    pub releases: Vec<String>,
    /// `rpm`/`files`: values for `{repo}` in `url` (BaseOS, AppStream, …).
    #[serde(default)]
    pub repos: Vec<String>,
    /// `rpm`/`files`: values for `{arch}` in `url` (x86_64, aarch64, …).
    #[serde(default)]
    pub arches: Vec<String>,
    /// `rpm`: Fedora-style metalink (may use the same placeholders); the checksum of
    /// `repomd.xml` must match it. For repositories that do not sign `repomd.xml` (EPEL).
    pub metalink: Option<String>,
    /// `files`: checksum lists in the folder (`CHECKSUM`, `sha256sum.txt`, …); GNU or BSD style.
    #[serde(default)]
    pub checksums: Vec<String>,
    /// `files`: signature of the (first) checksum list: detached or clear-signed.
    pub signature: Option<String>,
    /// `files`: only these names (`*` and `?` wildcards). Default: everything listed.
    #[serde(default)]
    pub include: Vec<String>,
    /// `files`: files fetched by name on every run, as they are, without a checksum list
    /// (Ubuntu's `meta-release` files). Nothing vouches for them but the HTTPS connection.
    #[serde(default)]
    pub unlisted: Vec<String>,
    /// `crates`/`go`/`maven`: what to mirror, with everything it depends on.
    /// crates: `serde`, `tokio@1.40` (a version requirement); go: `golang.org/x/net@v0.30.0`,
    /// `example.com/m@latest`; maven: `group:artifact:version` (or with packaging and classifier).
    #[serde(default)]
    pub packages: Vec<String>,
    /// `crates`/`go`/`maven`: exact versions from lock files: `Cargo.lock`, `go.sum`, or the
    /// output of `mvn dependency:list` (one `group:artifact:type:version:scope` per line).
    #[serde(default)]
    pub lockfiles: Vec<PathBuf>,
    /// `pypi`: the download ranking that says which projects are established:
    /// `"top-pypi-packages"` (the default: the public list of the 15,000 most-downloaded
    /// projects, fetched each run), a URL, or a file. `"none"`: only `packages` and `lockfiles`.
    pub ranking: Option<String>,
    /// `pypi`: only the first N projects of the ranking (default: all of it).
    pub top: Option<usize>,
    /// `pypi`: projects never taken (`*` and `?` wildcards), instead of the built-in list of
    /// large AI/ML frameworks. `[]` blocks nothing.
    pub block: Option<Vec<String>>,
    /// `pypi`: the Python versions of the clients, as a version specifier (default `>=3.10`).
    pub python: Option<String>,
    /// `pypi`: client platforms (default `["x86_64"]`; also `aarch64`). glibc wheels only.
    #[serde(default)]
    pub platforms: Vec<String>,
    /// `pypi`: newest N stable releases per project and Python version (default 3).
    pub keep_versions: Option<usize>,
    /// `pypi`: leave out files uploaded less than this many days ago (default 30).
    pub min_age_days: Option<u32>,
    /// `pypi`: also take pre-releases.
    #[serde(default)]
    pub prereleases: bool,
    /// `pypi`: when source archives are taken (default `fallback`).
    pub sdists: Option<Sdists>,
    /// `crates`: also follow dev-dependencies of the selected crates.
    #[serde(default)]
    pub dev_dependencies: bool,
    /// `crates`: where crate files are downloaded from (default: the index's `config.json`
    /// `dl`, normally `https://static.crates.io/crates/`). Stored under that host.
    /// `pypi`: where the index's files live (default `https://files.pythonhosted.org/packages/`).
    pub downloads: Option<String>,
    #[serde(default = "d_components")]
    pub components: Vec<String>,
    pub architectures: Option<Vec<String>>,
    pub source: Option<bool>,
    /// Mirror debian-installer (udeb) indices and packages.
    #[serde(default)]
    pub installer: bool,
    /// Ubuntu: also mirror the release upgrader that `do-release-upgrade` downloads
    /// (`dists/<suite>/main/dist-upgrader-all/current/`: the tool, its signature and the
    /// release announcements). Release files do not list these. Default: on for
    /// repositories whose Release says `Origin: Ubuntu`.
    pub release_upgrader: Option<bool>,
    /// Mirror Packages.diff/ pdiff directories.
    #[serde(default)]
    pub pdiffs: bool,
    /// Restrict i18n Translation files to these languages (default: all).
    pub languages: Option<Vec<String>>,
    /// Keyring file or directory (binary .gpg or armored .asc) for signature checks.
    pub keyring: Option<PathBuf>,
    pub verify: Option<VerifyMode>,
    pub clean: Option<CleanMode>,
    pub check_valid_until: Option<bool>,
    /// Directory below mirror_path. Default `<host>/<url path>` (apt-mirror layout).
    pub mirror_dir: Option<String>,
    /// Only mirror packages whose name matches one of these regexes.
    #[serde(default)]
    pub include_packages: Vec<String>,
    #[serde(default)]
    pub exclude_packages: Vec<String>,
    /// Skip index or pool paths matching these regexes.
    #[serde(default)]
    pub exclude_paths: Vec<String>,
    /// Paths (regex) that may be missing upstream without failing the suite.
    #[serde(default)]
    pub ignore_missing: Vec<String>,
    /// Additional files relative to `url` to copy verbatim (keys, ls-lR.gz, ...).
    #[serde(default)]
    pub extra_files: Vec<String>,
    /// Publish new indices even when some packages could not be fetched.
    #[serde(default)]
    pub publish_partial: bool,
    /// Accept a Release file older than the one already mirrored.
    #[serde(default)]
    pub allow_downgrade: bool,
    /// Follow redirects that lead from the repository's host to this machine or a private
    /// network (loopback, RFC 1918, link-local, ...). Off by default: a public mirror has
    /// no business sending a client there. Needed only when an internal upstream redirects
    /// to another internal host.
    #[serde(default)]
    pub allow_private_redirects: bool,
    pub user_agent: Option<String>,
    pub auth: Option<Auth>,
    #[serde(default = "d_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub global: Global,
    #[serde(default, rename = "repo")]
    pub repos: Vec<Repo>,
    /// Status reporting: one-way UDP/TCP streams and the local HTTP API.
    #[serde(default)]
    pub status: Status,
    /// Settings for `cheval daemon`.
    #[serde(default)]
    pub daemon: Daemon,
    /// Signing bundles (sending side) and what to accept (receiving side).
    #[serde(default)]
    pub bundle: Bundle,
}

/// `[bundle]`: who may feed this mirror. A bundle rewrites the mirror it is applied to,
/// Release files and all, so the receiving side takes only bundles signed by a key it
/// was given, and only from the sender's chain it knows.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Bundle {
    /// Sending side: the secret key `bundle create` signs with (from `cheval bundle keygen`).
    pub signing_key: Option<PathBuf>,
    /// Receiving side: public key files, or directories of `*.pub` files, whose signatures
    /// `bundle apply` and `ingest` accept.
    #[serde(default)]
    pub trusted_keys: Vec<PathBuf>,
    /// Receiving side: also apply bundles that carry no signature. Off by default; for
    /// senders older than cheval 0.9, or where the transfer path itself is trusted.
    #[serde(default)]
    pub allow_unsigned: bool,
    /// Receiving side (`ingest`): the chain ids accepted here. Empty: the first chain that
    /// arrives is the one, and any other must be listed here (or given to `--accept-chain`).
    #[serde(default)]
    pub chains: Vec<String>,
}

fn d_interval() -> u64 {
    2000
}
fn d_heartbeat() -> u64 {
    60
}
fn d_repeat() -> u8 {
    1
}
fn d_facility() -> String {
    "local0".into()
}
fn d_syslog_progress() -> u64 {
    30
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Status {
    /// How often progress is emitted during a run.
    #[serde(default = "d_interval")]
    pub interval_ms: u64,
    /// How often the daemon reports "alive" between runs.
    #[serde(default = "d_heartbeat")]
    pub heartbeat_secs: u64,
    /// Host name put into every message [default: the system host name].
    pub host: Option<String>,
    #[serde(default, rename = "sink")]
    pub sinks: Vec<Sink>,
    pub http: Option<HttpApi>,
}

impl Default for Status {
    fn default() -> Self {
        Status { interval_ms: d_interval(), heartbeat_secs: d_heartbeat(), host: None, sinks: Vec::new(), http: None }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum SinkFormat {
    /// One JSON object per datagram (UDP) or per line (TCP).
    #[default]
    Json,
    /// RFC 5424 syslog lines written for people.
    Syslog,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sink {
    /// `udp://host:port` (preferred) or `tcp://host:port`. Send-only either way.
    pub url: String,
    #[serde(default)]
    pub format: SinkFormat,
    /// UDP only: send every datagram this many times (loss protection).
    #[serde(default = "d_repeat")]
    pub repeat: u8,
    /// JSON only: file with a shared secret; adds an HMAC-SHA256 `mac` field.
    pub hmac_key_file: Option<PathBuf>,
    /// Syslog only: kern, user, daemon, local0 … local7.
    #[serde(default = "d_facility")]
    pub facility: String,
    /// Syslog only: at most one progress line per this many seconds.
    #[serde(default = "d_syslog_progress")]
    pub syslog_progress_secs: u64,
}

impl Sink {
    /// (is_tcp, "host:port")
    pub fn target(&self) -> Result<(bool, String)> {
        let (tcp, addr) = parse_stream_url(&self.url)?;
        if addr.ends_with(":0") {
            bail!("{:?}: port 0 is not a destination", self.url);
        }
        Ok((tcp, addr))
    }
    pub fn facility_code(&self) -> Result<u8> {
        syslog_facility(&self.facility)
    }
}

/// Split `udp://host:port` / `tcp://host:port` into (is_tcp, "host:port"). Port 0 is allowed
/// here: a listener may ask the system for any free port.
pub fn parse_stream_url(url: &str) -> Result<(bool, String)> {
    let (tcp, rest) = if let Some(r) = url.strip_prefix("udp://") {
        (false, r)
    } else if let Some(r) = url.strip_prefix("tcp://") {
        (true, r)
    } else {
        bail!("{url:?}: expected udp://host:port or tcp://host:port");
    };
    let rest = rest.trim_end_matches('/');
    let port = rest.rsplit_once(':').map(|(h, p)| (h, p.parse::<u16>()));
    match port {
        Some((h, Ok(_))) if !h.is_empty() => Ok((tcp, rest.to_string())),
        _ => bail!("{url:?}: expected udp://host:port or tcp://host:port"),
    }
}

pub fn syslog_facility(name: &str) -> Result<u8> {
    Ok(match name.to_ascii_lowercase().as_str() {
        "kern" => 0,
        "user" => 1,
        "daemon" => 3,
        "auth" => 4,
        "syslog" => 5,
        "cron" => 9,
        l if l.len() == 6 && l.starts_with("local") && l.as_bytes()[5].is_ascii_digit() && l.as_bytes()[5] <= b'7' => {
            16 + (l.as_bytes()[5] - b'0')
        }
        _ => bail!("unknown syslog facility {name:?} (use user, daemon or local0 … local7)"),
    })
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpApi {
    /// Address of the read-only HTTP API, e.g. "127.0.0.1:8611".
    pub listen: String,
    /// Bearer token clients must send. Required when `listen` is not a loopback address.
    pub token: Option<String>,
    pub token_file: Option<PathBuf>,
}

impl HttpApi {
    pub fn addr(&self) -> Result<std::net::SocketAddr> {
        self.listen.parse().with_context(|| format!("status.http.listen {:?}: expected ADDRESS:PORT", self.listen))
    }
    pub fn token(&self) -> Result<Option<String>> {
        read_secret(self.token.as_deref(), self.token_file.as_deref(), "status.http.token_file")
    }
}

/// A literal secret or the first line of a file.
pub fn read_secret(literal: Option<&str>, file: Option<&Path>, what: &str) -> Result<Option<String>> {
    if let Some(t) = literal {
        return Ok(Some(t.to_string()));
    }
    match file {
        Some(f) => {
            let text = std::fs::read_to_string(f).with_context(|| format!("{what}: cannot read {}", f.display()))?;
            let line = text.lines().next().unwrap_or("").trim().to_string();
            if line.is_empty() {
                bail!("{what}: {} is empty", f.display());
            }
            Ok(Some(line))
        }
        None => Ok(None),
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Daemon {
    /// Daily times ("03:17" or "03:17,15:17", local time) or an interval ("6h", "30m").
    /// Without a schedule the daemon only runs on SIGUSR1.
    pub schedule: Option<String>,
    /// Also start a run as soon as the daemon starts.
    #[serde(default)]
    pub run_on_start: bool,
}

pub struct Filters {
    pub include_packages: Vec<Regex>,
    pub exclude_packages: Vec<Regex>,
    pub exclude_paths: Vec<Regex>,
    pub ignore_missing: Vec<Regex>,
}

impl Filters {
    pub fn package_wanted(&self, name: &str) -> bool {
        (self.include_packages.is_empty() || self.include_packages.iter().any(|r| r.is_match(name)))
            && !self.exclude_packages.iter().any(|r| r.is_match(name))
    }
    pub fn path_excluded(&self, path: &str) -> bool {
        self.exclude_paths.iter().any(|r| r.is_match(path))
    }
    pub fn may_be_missing(&self, path: &str) -> bool {
        self.ignore_missing.iter().any(|r| r.is_match(path))
    }
    pub fn filters_packages(&self) -> bool {
        !self.include_packages.is_empty() || !self.exclude_packages.is_empty()
    }
}

fn compile(list: &[String], what: &str, repo: &str) -> Result<Vec<Regex>> {
    list.iter().map(|p| Regex::new(p).with_context(|| format!("repo {repo}: invalid {what} regex {p:?}"))).collect()
}

pub const APT_USER_AGENT: &str = "Debian APT-HTTP/1.3 (2.9.8)";

impl Global {
    pub fn mirror_path(&self) -> PathBuf {
        self.mirror_path.clone().unwrap_or_else(|| self.base_path.join("mirror"))
    }
    pub fn staging_path(&self) -> PathBuf {
        self.staging_path.clone().unwrap_or_else(|| self.base_path.join("staging"))
    }
    pub fn state_path(&self) -> PathBuf {
        self.state_path.clone().unwrap_or_else(|| self.base_path.join("state"))
    }
    pub fn snapshot_path(&self) -> PathBuf {
        self.snapshot_path.clone().unwrap_or_else(|| self.base_path.join("snapshots"))
    }
}

const PLACEHOLDERS: [&str; 3] = ["{release}", "{repo}", "{arch}"];

impl Repo {
    /// The part of `url` before the first placeholder, up to its last `/`: the directory all
    /// of an entry's repositories live under (the whole URL when there is no placeholder).
    pub fn url_prefix(&self) -> &str {
        match PLACEHOLDERS.iter().filter_map(|p| self.url.find(p)).min() {
            Some(i) => &self.url[..=self.url[..i].rfind('/').unwrap_or(0)],
            None => &self.url,
        }
    }

    /// The repositories of an `rpm` or `files` entry: one per combination of the values
    /// its URL uses, in configuration order.
    pub fn targets(&self, g: &Global) -> Result<Vec<Target>> {
        let lists: [(&str, &Vec<String>); 3] =
            [("{release}", &self.releases), ("{repo}", &self.repos), ("{arch}", &self.arches)];
        let mut combos: Vec<(String, Vec<String>)> = vec![(self.url.clone(), Vec::new())];
        for (ph, values) in lists {
            if !self.url.contains(ph) {
                continue;
            }
            combos = combos
                .into_iter()
                .flat_map(|(u, label)| {
                    values.iter().map(move |v| {
                        let mut l = label.clone();
                        l.push(v.clone());
                        (u.replace(ph, v), l)
                    })
                })
                .collect();
        }
        let prefix_root = self.root(g)?;
        let prefix = Url::parse(self.url_prefix()).with_context(|| format!("repo {}: bad url", self.name))?;
        combos
            .into_iter()
            .map(|(u, label)| {
                let mut url = Url::parse(&u).with_context(|| format!("repo {}: bad url {u}", self.name))?;
                let _ = url.set_username("");
                let _ = url.set_password(None);
                if !url.path().ends_with('/') {
                    let p = format!("{}/", url.path());
                    url.set_path(&p);
                }
                let rest = url.path().strip_prefix(prefix.path()).unwrap_or("").to_string();
                let rest = percent_encoding::percent_decode_str(&rest).decode_utf8_lossy().into_owned();
                let rest = rest.trim_matches('/');
                let dir = if rest.is_empty() {
                    prefix_root.clone()
                } else {
                    prefix_root
                        .join(crate::util::safe_rel_path(rest).with_context(|| format!("repo {}: {u}", self.name))?)
                };
                Ok(Target { label: if label.is_empty() { self.name.clone() } else { label.join("/") }, url, dir })
            })
            .collect()
    }

    /// Repository URL with credentials stripped and a guaranteed trailing slash. For an entry
    /// with placeholders: the directory above the first one.
    pub fn base_url(&self) -> Result<Url> {
        let mut u = Url::parse(self.url_prefix()).with_context(|| format!("repo {}: bad url", self.name))?;
        if !matches!(u.scheme(), "http" | "https") {
            bail!("repo {}: only http and https URLs are supported (got {})", self.name, u.scheme());
        }
        let _ = u.set_username("");
        let _ = u.set_password(None);
        u.set_query(None);
        u.set_fragment(None);
        if !u.path().ends_with('/') {
            let p = format!("{}/", u.path());
            u.set_path(&p);
        }
        Ok(u)
    }
    /// Credentials embedded in the URL (`https://user:pass@host/`), if any.
    pub fn url_credentials(&self) -> Option<(String, String)> {
        let u = Url::parse(&self.url).ok()?;
        if u.username().is_empty() {
            return None;
        }
        let dec = |s: &str| percent_encoding::percent_decode_str(s).decode_utf8_lossy().into_owned();
        Some((dec(u.username()), dec(u.password().unwrap_or(""))))
    }
    /// Local root directory of this repository.
    pub fn root(&self, g: &Global) -> Result<PathBuf> {
        let rel = match &self.mirror_dir {
            Some(d) => crate::util::safe_rel_path(d).with_context(|| format!("repo {}: mirror_dir", self.name))?,
            None => {
                let u = self.base_url()?;
                let mut host = u.host_str().unwrap_or("unknown").to_string();
                if let Some(p) = u.port() {
                    host = format!("{host}:{p}");
                }
                let decoded = percent_encoding::percent_decode_str(u.path()).decode_utf8_lossy().into_owned();
                let mut p = PathBuf::from(host);
                let trimmed = decoded.trim_matches('/');
                if !trimmed.is_empty() {
                    p.push(crate::util::safe_rel_path(trimmed)?);
                }
                p
            }
        };
        Ok(g.mirror_path().join(rel))
    }
    /// Every directory this entry writes: its root, and for `crates` also the download host's
    /// directory. Bundles, cleanup and grouping cover all of them.
    pub fn dirs(&self, g: &Global) -> Result<Vec<PathBuf>> {
        let mut v = vec![self.root(g)?];
        if self.format == Format::Crates {
            v.push(url_dir(g, &self.crate_downloads())?);
        }
        if self.format == Format::Pypi {
            v.push(url_dir(g, &self.pypi_downloads())?);
        }
        Ok(v)
    }

    /// `pypi`: the location of the index's files (configured, or PyPI's file host).
    pub fn pypi_downloads(&self) -> String {
        let d = self.downloads.clone().unwrap_or_else(|| "https://files.pythonhosted.org/packages/".to_string());
        if d.ends_with('/') { d } else { format!("{d}/") }
    }

    /// `pypi`: the ranking as a URL, when it is fetched (not a file, not `"none"`).
    pub fn pypi_ranking_url(&self) -> Option<String> {
        match self.ranking.as_deref() {
            None | Some("top-pypi-packages") => Some(TOP_PYPI_PACKAGES.to_string()),
            Some(r) if r.starts_with("http://") || r.starts_with("https://") => Some(r.to_string()),
            _ => None,
        }
    }

    /// `crates`: the download location (configured, or crates.io's CDN).
    pub fn crate_downloads(&self) -> String {
        let d = self.downloads.clone().unwrap_or_else(|| "https://static.crates.io/crates/".to_string());
        if d.ends_with('/') { d } else { format!("{d}/") }
    }

    pub fn architectures<'a>(&'a self, g: &'a Global) -> &'a [String] {
        self.architectures.as_deref().unwrap_or(&g.architectures)
    }
    pub fn source(&self, g: &Global) -> bool {
        self.source.unwrap_or(g.source)
    }
    pub fn verify(&self, g: &Global) -> VerifyMode {
        self.verify.unwrap_or(g.verify)
    }
    pub fn clean(&self, g: &Global) -> CleanMode {
        self.clean.unwrap_or(g.clean)
    }
    pub fn check_valid_until(&self, g: &Global) -> bool {
        self.check_valid_until.unwrap_or(g.check_valid_until)
    }
    pub fn user_agent(&self, g: &Global) -> String {
        let ua = self.user_agent.clone().unwrap_or_else(|| g.user_agent.clone());
        if ua.eq_ignore_ascii_case("apt") { APT_USER_AGENT.to_string() } else { ua }
    }
    pub fn filters(&self) -> Result<Filters> {
        Ok(Filters {
            include_packages: compile(&self.include_packages, "include_packages", &self.name)?,
            exclude_packages: compile(&self.exclude_packages, "exclude_packages", &self.name)?,
            exclude_paths: compile(&self.exclude_paths, "exclude_paths", &self.name)?,
            ignore_missing: compile(&self.ignore_missing, "ignore_missing", &self.name)?,
        })
    }
    pub fn is_flat(suite: &str) -> bool {
        suite.ends_with('/')
    }
    /// Directory of a suite's metadata relative to the repository root.
    pub fn dist_dir(suite: &str) -> Result<PathBuf> {
        if Self::is_flat(suite) {
            let t = suite.trim_start_matches("./").trim_matches('/');
            if t.is_empty() || t == "." { Ok(PathBuf::new()) } else { crate::util::safe_rel_path(t) }
        } else {
            Ok(Path::new("dists").join(crate::util::safe_rel_path(suite)?))
        }
    }
}

/// `mirror_path/<host[:port]>/<path>` for a URL, as `Repo::root` lays out repositories.
pub fn url_dir(g: &Global, url: &str) -> Result<PathBuf> {
    let u = Url::parse(url).with_context(|| format!("bad url {url}"))?;
    let mut host = u.host_str().unwrap_or("unknown").to_string();
    if let Some(p) = u.port() {
        host = format!("{host}:{p}");
    }
    let decoded = percent_encoding::percent_decode_str(u.path()).decode_utf8_lossy().into_owned();
    let mut p = g.mirror_path().join(host);
    let trimmed = decoded.trim_matches('/');
    if !trimmed.is_empty() {
        p.push(crate::util::safe_rel_path(trimmed)?);
    }
    Ok(p)
}

impl Config {
    pub fn load(path: &Path) -> Result<Config> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("cannot read config file {}", path.display()))?;
        let cfg: Config =
            toml::from_str(&text).with_context(|| format!("cannot parse config file {}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        let g = &self.global;
        for c in &self.bundle.chains {
            if c.is_empty() || c.len() > 64 || !c.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
            {
                bail!("bundle.chains: {c:?} is not a chain id (see the `chain` a bundle reports when it is made)");
            }
        }
        if g.threads == 0 || g.per_host == 0 || g.repo_parallel == 0 {
            bail!("threads, per_host and repo_parallel must be at least 1");
        }
        if let Some(r) = &g.rate_limit {
            crate::util::parse_size(r).context("global.rate_limit")?;
        }
        let mut names = HashSet::new();
        for r in &self.repos {
            if r.name.is_empty() || !r.name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')) {
                bail!("repo name {:?} must be non-empty and use only [A-Za-z0-9._-]", r.name);
            }
            if !names.insert(r.name.as_str()) {
                bail!("duplicate repo name {:?}", r.name);
            }
            r.base_url()?;
            r.root(g)?;
            r.filters()?;
            match r.format {
                Format::Apt => {
                    if r.suites.is_empty() {
                        bail!("repo {}: at least one suite is required", r.name);
                    }
                    for s in &r.suites {
                        Repo::dist_dir(s).with_context(|| format!("repo {}: suite {s:?}", r.name))?;
                    }
                    if r.architectures(g).is_empty() && !r.source(g) {
                        bail!("repo {}: no architectures and no source — nothing to mirror", r.name);
                    }
                    let rpm_only = [
                        ("releases", r.releases.is_empty()),
                        ("repos", r.repos.is_empty()),
                        ("arches", r.arches.is_empty()),
                        ("metalink", r.metalink.is_none()),
                        ("checksums", r.checksums.is_empty()),
                        ("signature", r.signature.is_none()),
                        ("include", r.include.is_empty()),
                        ("unlisted", r.unlisted.is_empty()),
                        ("packages", r.packages.is_empty()),
                        ("lockfiles", r.lockfiles.is_empty()),
                        ("downloads", r.downloads.is_none()),
                    ];
                    if let Some((k, _)) = rpm_only.iter().find(|(_, unset)| !unset) {
                        bail!("repo {}: `{k}` is for format = \"rpm\" or \"files\"", r.name);
                    }
                }
                Format::Crates | Format::Go | Format::Maven | Format::Pypi => {
                    let other = [
                        ("suites", r.suites.is_empty()),
                        ("releases", r.releases.is_empty()),
                        ("repos", r.repos.is_empty()),
                        ("arches", r.arches.is_empty()),
                        ("metalink", r.metalink.is_none()),
                        ("checksums", r.checksums.is_empty()),
                        ("signature", r.signature.is_none()),
                        ("include", r.include.is_empty()),
                        ("unlisted", r.unlisted.is_empty()),
                        ("release_upgrader", r.release_upgrader.is_none()),
                        ("extra_files", r.extra_files.is_empty()),
                    ];
                    if let Some((k, _)) = other.iter().find(|(_, unset)| !unset) {
                        bail!("repo {}: `{k}` does not apply to format = \"{}\"", r.name, r.format);
                    }
                    let pypi = r.format == Format::Pypi;
                    let ranked = pypi && r.ranking.as_deref() != Some("none");
                    if r.packages.is_empty() && r.lockfiles.is_empty() && !ranked {
                        bail!(
                            "repo {}: format = \"{}\" needs `packages` or `lockfiles` (what to mirror)",
                            r.name,
                            r.format
                        );
                    }
                    let pypi_only = [
                        ("ranking", r.ranking.is_none()),
                        ("top", r.top.is_none()),
                        ("block", r.block.is_none()),
                        ("python", r.python.is_none()),
                        ("platforms", r.platforms.is_empty()),
                        ("keep_versions", r.keep_versions.is_none()),
                        ("min_age_days", r.min_age_days.is_none()),
                        ("prereleases", !r.prereleases),
                        ("sdists", r.sdists.is_none()),
                    ];
                    if !pypi && let Some((k, _)) = pypi_only.iter().find(|(_, unset)| !unset) {
                        bail!("repo {}: `{k}` is for format = \"pypi\"", r.name);
                    }
                    if pypi {
                        Url::parse(&r.pypi_downloads()).with_context(|| format!("repo {}: downloads", r.name))?;
                        if r.keep_versions == Some(0) || r.top == Some(0) {
                            bail!("repo {}: `keep_versions` and `top` must be at least 1", r.name);
                        }
                        for p in &r.platforms {
                            if !matches!(p.as_str(), "x86_64" | "amd64" | "aarch64" | "arm64") {
                                bail!("repo {}: unknown platform {p:?} (x86_64 or aarch64)", r.name);
                            }
                        }
                        if let Some(f) = r.ranking.as_deref()
                            && f != "none"
                            && f != "top-pypi-packages"
                            && r.pypi_ranking_url().is_none()
                            && !Path::new(f).is_file()
                        {
                            bail!("repo {}: ranking file {f} does not exist", r.name);
                        }
                    }
                    for l in &r.lockfiles {
                        if !l.is_file() {
                            bail!("repo {}: lock file {} does not exist", r.name, l.display());
                        }
                    }
                    if r.downloads.is_some() && !matches!(r.format, Format::Crates | Format::Pypi) {
                        bail!("repo {}: `downloads` is for format = \"crates\" or \"pypi\"", r.name);
                    }
                    if r.dev_dependencies && r.format != Format::Crates {
                        bail!("repo {}: `dev_dependencies` is for format = \"crates\"", r.name);
                    }
                    if r.format == Format::Crates {
                        Url::parse(&r.crate_downloads()).with_context(|| format!("repo {}: downloads", r.name))?;
                    }
                }
                Format::Rpm | Format::Files => {
                    if !r.suites.is_empty() {
                        bail!(
                            "repo {}: `suites` is for APT; RPM and files entries use `releases`, `repos` and `arches`",
                            r.name
                        );
                    }
                    for (ph, values, key) in [
                        ("{release}", &r.releases, "releases"),
                        ("{repo}", &r.repos, "repos"),
                        ("{arch}", &r.arches, "arches"),
                    ] {
                        match (r.url.contains(ph), values.is_empty()) {
                            (true, true) => bail!("repo {}: the url uses {ph} but `{key}` is empty", r.name),
                            (false, false) => bail!("repo {}: `{key}` is set but the url has no {ph}", r.name),
                            _ => {}
                        }
                        for v in values {
                            if v.is_empty() || v.contains('/') || v == "." || v == ".." {
                                bail!("repo {}: {key} value {v:?} must be one path segment", r.name);
                            }
                        }
                    }
                    let targets = r.targets(g)?;
                    if targets.is_empty() {
                        bail!("repo {}: nothing to mirror", r.name);
                    }
                    if r.format == Format::Files {
                        if r.checksums.is_empty() && r.unlisted.is_empty() {
                            bail!(
                                "repo {}: format = \"files\" needs `checksums` (the file listing the files and their hashes) \
                                 or `unlisted` (files taken by name, unchecked)",
                                r.name
                            );
                        }
                        if !r.unlisted.is_empty() && r.verify(g) == VerifyMode::Require {
                            bail!(
                                "repo {}: `unlisted` files cannot be verified; verify = \"require\" forbids them",
                                r.name
                            );
                        }
                        for c in r.checksums.iter().chain(r.signature.iter()).chain(r.unlisted.iter()) {
                            if c.contains('/') || c.is_empty() {
                                bail!("repo {}: {c:?} must be a file name in the folder", r.name);
                            }
                        }
                    } else if !r.checksums.is_empty()
                        || r.signature.is_some()
                        || !r.include.is_empty()
                        || !r.unlisted.is_empty()
                    {
                        bail!(
                            "repo {}: `checksums`, `signature`, `include` and `unlisted` are for format = \"files\"",
                            r.name
                        );
                    }
                    if r.release_upgrader.is_some() {
                        bail!("repo {}: `release_upgrader` is for APT entries", r.name);
                    }
                    if !r.packages.is_empty() || !r.lockfiles.is_empty() || r.downloads.is_some() {
                        bail!(
                            "repo {}: `packages`, `lockfiles` and `downloads` are for crates, go and maven entries",
                            r.name
                        );
                    }
                    if r.format == Format::Files && r.metalink.is_some() {
                        bail!("repo {}: `metalink` is for format = \"rpm\"", r.name);
                    }
                }
            }
            for e in &r.extra_files {
                crate::util::safe_rel_path(e).with_context(|| format!("repo {}: extra_files", r.name))?;
            }
            if r.verify(g) == VerifyMode::Require && r.keyring.is_none() && r.metalink.is_none() {
                bail!(
                    "repo {}: verify = \"require\" needs a keyring{}",
                    r.name,
                    if r.format == Format::Rpm { " or a metalink" } else { "" }
                );
            }
            if r.format != Format::Apt && !r.extra_files.is_empty() {
                bail!("repo {}: `extra_files` is for APT entries", r.name);
            }
            if let Some(k) = &r.keyring
                && !k.exists()
            {
                bail!("repo {}: keyring {} does not exist", r.name, k.display());
            }
        }
        self.validate_status()
    }

    /// The `[status]` and `[daemon]` sections.
    pub fn validate_status(&self) -> Result<()> {
        let st = &self.status;
        if st.interval_ms < 200 {
            bail!("status.interval_ms must be at least 200");
        }
        if st.heartbeat_secs == 0 {
            bail!("status.heartbeat_secs must be at least 1");
        }
        for k in &st.sinks {
            let (tcp, _) = k.target().context("status.sink.url")?;
            if !(1..=5).contains(&k.repeat) {
                bail!("status.sink {}: repeat must be between 1 and 5", k.url);
            }
            if tcp && k.repeat != 1 {
                bail!("status.sink {}: repeat only applies to udp:// sinks", k.url);
            }
            k.facility_code().with_context(|| format!("status.sink {}", k.url))?;
            if k.format == SinkFormat::Syslog && k.hmac_key_file.is_some() {
                bail!("status.sink {}: hmac_key_file only applies to format = \"json\"", k.url);
            }
        }
        if let Some(h) = &st.http {
            let addr = h.addr()?;
            if h.token.is_some() && h.token_file.is_some() {
                bail!("status.http: set token or token_file, not both");
            }
            if !addr.ip().is_loopback() && h.token.is_none() && h.token_file.is_none() {
                bail!("status.http.listen {addr} is not a loopback address: set token or token_file");
            }
        }
        if let Some(s) = &self.daemon.schedule {
            crate::schedule::Schedule::parse(s).context("daemon.schedule")?;
        }
        Ok(())
    }
}

pub const EXAMPLE: &str = include_str!("../../../examples/cheval.toml");

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn example_parses() {
        let cfg: Config = toml::from_str(EXAMPLE).expect("examples/cheval.toml must stay valid");
        assert!(cfg.repos.len() >= 6);
        assert_eq!(cfg.repos[0].root(&cfg.global).unwrap(), PathBuf::from("/srv/cheval/mirror/deb.debian.org/debian"));
        let gl = cfg.repos.iter().find(|r| r.name == "gitlab-ee-trixie").unwrap();
        assert_eq!(
            gl.root(&cfg.global).unwrap(),
            PathBuf::from("/srv/cheval/mirror/packages.gitlab.com/gitlab/gitlab-ee/debian/trixie")
        );
        assert_eq!(Repo::dist_dir("./").unwrap(), PathBuf::new());
        assert_eq!(Repo::dist_dir("sub/dir/").unwrap(), PathBuf::from("sub/dir"));
        assert_eq!(Repo::dist_dir("noble").unwrap(), PathBuf::from("dists/noble"));
        assert!(Repo::dist_dir("../x").is_err());
    }
    #[test]
    fn commented_status_example_is_valid() {
        // The daemon/status block ships commented out; make sure it still parses when enabled.
        let at = EXAMPLE.find("# --- Daemon:").expect("daemon section in the example");
        let setting = Regex::new(r"^# (\[|[a-z_]+\s*=)").unwrap();
        let enabled: String =
            EXAMPLE[at..].lines().filter(|l| setting.is_match(l)).map(|l| &l[2..]).collect::<Vec<_>>().join("\n");
        let text = format!("{}\n{enabled}", &EXAMPLE[..at]);
        let cfg: Config = toml::from_str(&text).unwrap_or_else(|e| panic!("{e}\n{enabled}"));
        cfg.validate_status().unwrap();
        assert_eq!(cfg.daemon.schedule.as_deref(), Some("03:17"));
        assert_eq!(cfg.status.sinks.len(), 3);
        assert_eq!(cfg.status.sinks[2].format, SinkFormat::Syslog);
        assert_eq!(cfg.status.sinks[1].repeat, 2);
        assert_eq!(cfg.status.http.unwrap().listen, "127.0.0.1:8611");
    }

    #[test]
    fn url_credentials_are_stripped() {
        let cfg: Config = toml::from_str("[global]\nbase_path = \"/x\"\n[[repo]]\nname = \"a\"\nurl = \"https://u:p%40ss@h.example:8443/r\"\nsuites = [\"s\"]\n").unwrap();
        let r = &cfg.repos[0];
        assert_eq!(r.base_url().unwrap().as_str(), "https://h.example:8443/r/");
        assert_eq!(r.url_credentials(), Some(("u".into(), "p@ss".into())));
        assert_eq!(r.root(&cfg.global).unwrap(), PathBuf::from("/x/mirror/h.example:8443/r"));
    }

    fn parse(extra: &str) -> Result<Config> {
        let cfg: Config = toml::from_str(&format!("[global]\nbase_path = \"/srv/cheval\"\n{extra}"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    #[test]
    fn rpm_templates_expand_in_order() {
        let cfg = parse(
            r#"
            [[repo]]
            name     = "rocky"
            format   = "rpm"
            url      = "https://dl.rockylinux.org/pub/rocky/{release}/{repo}/{arch}/os/"
            releases = ["9"]
            repos    = ["BaseOS", "AppStream", "CRB"]
            arches   = ["x86_64"]
            "#,
        )
        .unwrap();
        let r = &cfg.repos[0];
        assert_eq!(r.format, Format::Rpm);
        assert_eq!(r.root(&cfg.global).unwrap(), PathBuf::from("/srv/cheval/mirror/dl.rockylinux.org/pub/rocky"));
        let t = r.targets(&cfg.global).unwrap();
        let got: Vec<(&str, &str, PathBuf)> =
            t.iter().map(|t| (t.label.as_str(), t.url.as_str(), t.dir.clone())).collect();
        let m = PathBuf::from("/srv/cheval/mirror/dl.rockylinux.org/pub/rocky");
        assert_eq!(
            got,
            vec![
                (
                    "9/BaseOS/x86_64",
                    "https://dl.rockylinux.org/pub/rocky/9/BaseOS/x86_64/os/",
                    m.join("9/BaseOS/x86_64/os")
                ),
                (
                    "9/AppStream/x86_64",
                    "https://dl.rockylinux.org/pub/rocky/9/AppStream/x86_64/os/",
                    m.join("9/AppStream/x86_64/os")
                ),
                ("9/CRB/x86_64", "https://dl.rockylinux.org/pub/rocky/9/CRB/x86_64/os/", m.join("9/CRB/x86_64/os")),
            ]
        );
    }

    #[test]
    fn entries_without_placeholders_are_one_repository() {
        let cfg = parse(
            r#"
            [[repo]]
            name      = "c7-isos"
            format    = "files"
            url       = "https://vault.centos.org/7.9.2009/isos/x86_64/"
            checksums = ["sha256sum.txt"]
            signature = "sha256sum.txt.asc"
            include   = ["CentOS-7-x86_64-DVD-2207-02.iso"]
            "#,
        )
        .unwrap();
        let t = cfg.repos[0].targets(&cfg.global).unwrap();
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].label, "c7-isos");
        assert_eq!(t[0].dir, PathBuf::from("/srv/cheval/mirror/vault.centos.org/7.9.2009/isos/x86_64"));
    }

    #[test]
    fn rpm_and_files_settings_are_checked() {
        let bad = [
            (
                r#"format = "rpm"
                url = "https://x/{release}/os/""#,
                "releases` is empty",
            ),
            (
                r#"format = "rpm"
                url = "https://x/os/"
                arches = ["x86_64"]"#,
                "url has no {arch}",
            ),
            (
                r#"format = "rpm"
                url = "https://x/{repo}/"
                repos = ["../etc"]"#,
                "one path segment",
            ),
            (
                r#"format = "rpm"
                url = "https://x/os/"
                suites = ["stable"]"#,
                "`suites` is for APT",
            ),
            (
                r#"format = "files"
                url = "https://x/isos/""#,
                "needs `checksums`",
            ),
            (
                r#"url = "https://x/debian"
                suites = ["stable"]
                arches = ["x86_64"]"#,
                "`arches` is for format",
            ),
            (
                r#"format = "rpm"
                url = "https://x/os/"
                include = ["*.iso"]"#,
                "are for format = \"files\"",
            ),
        ];
        for (body, want) in bad {
            let e = parse(&format!("[[repo]]\nname = \"x\"\n{body}")).unwrap_err().to_string();
            assert!(e.contains(want), "{body}: {e}");
        }
    }

    /// examples/ubuntu-release-upgrades.toml is valid.
    #[test]
    fn release_upgrade_example_configuration() {
        let text = include_str!("../../../examples/ubuntu-release-upgrades.toml")
            .replace("[global]\nbase_path     = \"/srv/cheval\"\n", "")
            .replace("verify     = \"require\"", "");
        let cfg = parse(&text).unwrap();
        assert_eq!(cfg.repos.len(), 2);
        assert_eq!(cfg.repos[1].unlisted, ["meta-release", "meta-release-lts"]);
        assert!(cfg.repos[1].root(&cfg.global).unwrap().ends_with("mirror/changelogs.ubuntu.com"));
        assert!(parse("[[repo]]\nname = \"f\"\nformat = \"files\"\nurl = \"https://h/\"").is_err());
        assert!(
            parse("[[repo]]\nname = \"r\"\nformat = \"rpm\"\nurl = \"https://h/\"\nrelease_upgrader = true").is_err()
        );
    }

    /// examples/registries.toml is valid and lays out as documented.
    #[test]
    fn registry_example_configuration() {
        let text =
            include_str!("../../../examples/registries.toml").replace("[global]\nbase_path = \"/srv/cheval\"\n", "");
        let cfg = parse(&text).unwrap();
        let g = &cfg.global;
        let dirs: Vec<Vec<String>> = cfg
            .repos
            .iter()
            .map(|r| {
                r.dirs(g)
                    .unwrap()
                    .iter()
                    .map(|d| d.strip_prefix(g.mirror_path()).unwrap().display().to_string())
                    .collect()
            })
            .collect();
        assert_eq!(
            dirs,
            vec![
                vec!["index.crates.io".to_string(), "static.crates.io/crates".to_string()],
                vec!["proxy.golang.org".to_string()],
                vec!["repo.maven.apache.org/maven2".to_string()],
            ]
        );
        assert!(cfg.repos.iter().all(|r| r.format.is_registry()));
    }

    /// examples/rpm-targets.toml is valid and expands as documented.
    #[test]
    fn rpm_example_configuration() {
        let dir = env!("CARGO_MANIFEST_DIR");
        let text = include_str!("../../../examples/rpm-targets.toml")
            .replace("/etc/cheval/keys/rocky", dir)
            .replace("/etc/cheval/keys/centos", dir);
        let cfg = parse(&text).unwrap();
        let counts: Vec<(&str, usize)> =
            cfg.repos.iter().map(|r| (r.name.as_str(), r.targets(&cfg.global).unwrap().len())).collect();
        assert_eq!(
            counts,
            vec![
                ("rocky", 3),
                ("rocky-isos", 1),
                ("stream9", 3),
                ("stream9-isos", 1),
                ("stream8", 3),
                ("stream8-isos", 1),
                ("centos-vault", 6),
                ("centos7-isos", 1),
                ("centos6-isos", 1),
                ("epel", 2),
                ("epel-archive", 2),
            ]
        );
        let vault: Vec<String> = cfg.repos[6].targets(&cfg.global).unwrap().iter().map(|t| t.url.to_string()).collect();
        assert_eq!(vault[0], "https://vault.centos.org/6.10/os/x86_64/");
        assert_eq!(vault[5], "https://vault.centos.org/7.9.2009/extras/x86_64/");
    }
}
