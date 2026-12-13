# cheval

<p align="center">
  <img src="assets/cheval-woodcut.gif" width="800"
       alt="Woodcut-style print of a black horse rearing on its hind legs before its reflection in a cheval mirror, mane and tail blowing in the wind">
</p>

A fast, consistent, verifiable **APT repository mirror** written in Rust, with a
terminal UI. A replacement for `apt-mirror` and Refrapt. Since 0.8.0 it also mirrors
**RPM (yum/dnf) repositories and installer ISOs**, experimentally (see
[RPM repositories and ISOs](#rpm-repositories-and-isos-experimental)), and since 0.9.0
selected packages from **crates.io, Go module proxies and Maven Central** (see
[Package registries](#package-registries-cratesio-go-maven-experimental)).

**Documentation:** this README, the manual page (`man cheval`), and the
[wiki](https://github.com/nc-intezra/cheval/wiki) (configuration, everyday use, pitfalls
and the roadmap).

```
┌ cheval · /srv/cheval → /srv/cheval/mirror  RUNNING  elapsed 00:14 ─────────────────────────────┐
│██████████████████████ 72.6%  346.0 MiB / 476.7 MiB                        ▂▄▆▆▇▆▆▇▆▅▆▆▇▆▆▆▇▆│
│↓ 29.8 MiB/s   ETA 00:04   files 149 fetched · 2 present · 308 total   0 failed   1 warnings     │
├ Repositories (3) ──────────────────────────────────────────────────────────────────────────────┤
│ubuntu-backports     downloading  ███████████░░░░░  71.3%  114/206     326.2 MiB / 457.4 MiB     │
│ubuntu-proposed      indices      ████████████████ 100.0%  37/102      19.8 MiB / 19.8 MiB       │
│bad-suite            FAILED       ░░░░░░░░░░░░░░░░   0.0%  0/0         0 B / 0 B                 │
├ Active transfers (8) ──────────────────────────────────────────────────────────────────────────┤
│ubuntu-backpor …/libreoffice-dev-doc_26.2.5.2-0ubuntu0…_all.deb  ██████░░  73% 195.8 MiB  6 MiB/s│
├ Log ───────────────────────────────────────────────────────────────────────────────────────────┤
│00:25:08 [ubuntu-backports] suite noble-backports: signature OK (key F6ECB376…991BC93C)         │
│00:25:08 [bad-suite] suite does-not-exist: no InRelease or Release at https://… (try `probe`)   │
└ q q: stop · ↑↓ PgUp PgDn: scroll log · f: follow · e: warnings only · v: verbose ──────────────┘
```

## Why another mirror tool

| Problem with apt-mirror / Refrapt | What cheval does |
|---|---|
| Mirror is inconsistent while (and after a failed) sync: new indices next to missing packages → clients see `Hash Sum mismatch` / 404 | Indices are staged privately and published **only after every package they reference is present and verified**. by-hash files go first, `InRelease` last. A failed suite keeps its previous, working state. |
| Files are trusted by size, or not checked at all | Every download is checksummed while streaming (SHA-256/512 from the signed index). `--recheck hash` and `cheval verify --full` re-audit what is on disk. |
| No signature checking | Built-in OpenPGP verification of `InRelease` / `Release.gpg` (pure Rust, no `gpgv`). |
| `clean` scripts that delete the wrong things | Deletion only when every repository sharing a directory completed; a percentage guard; `clean = "report"`; superseded by-hash files are kept for a grace period. |
| Interrupted downloads restart; `wget` dependency | HTTP range resume, retries with back-off, `Retry-After`, stall detection; no external tools. |
| Silent failure on wrong URLs/suites; missing indices ignored | Wrong suite, unpublished architecture/component, missing index → explicit errors or warnings and a non-zero exit code. |
| Only `Packages`; i18n/dep11/cnf/Contents incomplete | Everything the `Release` file lists for your components/architectures is mirrored (AppStream `dep11`, `cnf`, `i18n`, `Contents`, optional pdiffs, udebs, sources). |
| Third-party repositories fail (user-agent blocks, redirects to object storage, flat layouts, auth) | Per-repo user agent (`"apt"`), credential-safe redirect following, flat repositories, Basic/Bearer/header/client-certificate auth, `%`/`+`/space-safe URLs, `cheval probe`. |
| Progress per file only, no overview | TUI with byte-accurate progress, speed graph, ETA, per-repository state, live transfers and a scrollable log; plain log mode for cron. |

## Install

**Debian / Ubuntu / Raspberry Pi OS:** download the `.deb` for your architecture from
the [releases page](https://github.com/nc-intezra/cheval/releases) and install it:

```sh
sudo apt install ./cheval_0.9.1_amd64.deb     # dpkg --print-architecture tells you which
```

| Package | For |
|---|---|
| `cheval_<version>_amd64.deb` | 64-bit x86 PCs and servers |
| `cheval_<version>_arm64.deb` | 64-bit ARM: Raspberry Pi 3/4/5 with a 64-bit OS, ARM servers |
| `cheval_<version>_armhf.deb` | 32-bit ARM: every Raspberry Pi (including Pi 1 and Zero) on 32-bit Raspberry Pi OS, and Debian/Ubuntu armhf. Built for ARMv6 hard-float. |

The package contains a statically linked binary (no library dependencies, works on
any release), the example configuration in `/usr/share/doc/cheval/examples/`, an
empty `/etc/cheval/`, and a systemd service and timer that are installed but **not
enabled**. It creates an unprivileged `cheval` system user for that service; give
that user ownership of your `base_path` before enabling the timer
(`systemctl enable --now cheval.timer`).

**Other systems:** the release also carries a static `tar.gz` per architecture. Check either download
against `SHA256SUMS`.

**From source** (Rust 1.89 or newer):

```sh
cargo build --release
install -m755 target/release/cheval /usr/local/bin/
packaging/build-deb.sh target/release/cheval 0.9.1 . dist    # optional: your own .deb
```

The `.deb` installs the manual page: `man cheval`. From a tarball or a source checkout,
read it with `man ./man/cheval.1`.

## Quick start

```sh
cheval example > /etc/cheval/cheval.toml      # annotated template — edit it
# or convert what you already have:
cheval import /etc/apt/mirror.list            # apt-mirror / Refrapt config
cheval import /etc/apt/sources.list /etc/apt/sources.list.d/*

cheval check                 # validate, show what goes where
cheval sync --dry-run        # fetch indices, report download size, publish nothing
cheval sync                  # TUI on a terminal, plain log otherwise
cheval verify --full         # offline audit of the mirror against its signed indices
cheval sources --base-url http://mirror.lan   # sources.list lines for clients
```

The configuration file is looked up as `-c FILE`, `$CHEVAL_CONFIG`, `./cheval.toml`,
`/etc/cheval/cheval.toml`. A minimal one:

```toml
[global]
base_path = "/srv/cheval"
architectures = ["amd64"]

[[repo]]
name       = "ubuntu"
url        = "http://archive.ubuntu.com/ubuntu"
suites     = ["noble", "noble-updates", "noble-security"]
components = ["main", "restricted", "universe", "multiverse"]
keyring    = "/usr/share/keyrings/ubuntu-archive-keyring.gpg"
```

Files land in `/srv/cheval/mirror/<host>/<path>/…` — the same layout apt-mirror uses,
so an existing apt-mirror tree can be adopted: point `base_path` (or `mirror_path`) at
it and the first run only downloads what is missing or wrong.

See [`examples/cheval.toml`](examples/cheval.toml) for every option.

### Commands

| Command | Purpose |
|---|---|
| `sync [--dry-run] [--only NAME]… [--recheck hash] [--no-clean] [--force-clean] [--no-tui] [--exit-when-done] [-v]` | Mirror |
| `verify [--full] [--only NAME]…` | Offline check: signatures, indices, every package present (and hashed with `--full`) |
| `probe URL [SUITE…]` | Inspect an unknown repository, report layout/redirects, print a config snippet |
| `import FILE…` | Convert `sources.list`, deb822 `.sources`, apt-mirror `mirror.list`, Refrapt config |
| `sources --base-url URL [--deb822]` | Client configuration for the mirror |
| `snapshot create [NAME] \| list \| delete NAME` | Hard-linked point-in-time copies |
| `bundle create OUT.tar [--only NAME]… [--full] [--compress[=LEVEL]] \| apply IN.tar [--to DIR] \| keygen KEY` | Incremental, signed transfer across an air gap, for the whole mirror or single repositories |
| `ingest DROP [--to DIR] [--once] [--gap-wait D] [--verify off\|quick\|full]` | Receiving end of a data diode: apply bundles from a drop folder as they arrive, in order |
| `daemon [--run-on-start]` | Stay up: run syncs on `[daemon] schedule`, keep status streams and the HTTP API alive |
| `status listen [URL] [--http ADDR] [--forward URL]… [--hmac-key-file FILE]` | Receive the status stream on the far side of a diode: progress screen and HTTP API |
| `check`, `example` | Validate configuration, print the template |
| `version` (alias `about`) | Logo, version and build target (`--version` stays a single machine-readable line) |

Exit codes: `0` success, `1` one or more suites failed (previous state kept), `2`
usage/configuration error, `130` interrupted. `state/last-run.json` holds a machine-readable
summary for monitoring; `log/cheval.log` the full log.

### TUI keys

`q q` (twice) or `Ctrl-C` stop cleanly · `↑ ↓ PgUp PgDn Home End` scroll the log ·
`f` follow · `e` warnings and errors only · `v` verbose (retries, per-index details).
After the run the screen stays until `q`/`Enter` (`--exit-when-done` to leave at once).
Without a terminal (cron, systemd, pipes) cheval prints log lines and a status line
every 10 seconds instead.

### Logo

The TUI shows the cheval mark when the terminal is big enough to spare the room: the
framed block logo above the progress screen from 34 rows, the four-row title-bar
version from 26 rows, and nothing on a classic 80×24 terminal. The version is always
shown at the right of the footer when it fits. `cheval version` prints the framed
stencil logo.

Where the locale is not UTF-8 (or `TERM=dumb`), cheval draws an ASCII-only version of
the block logo instead. Override the choice with `--logo auto|unicode|ascii|off` or
`CHEVAL_LOGO`; the flag wins.

## How a run works

1. **Release** — `InRelease` (or `Release` + `Release.gpg`) is fetched into `staging/`
   and its signature checked against the repo's `keyring`. Expired (`Valid-Until`) and
   older-than-mirrored Release files are refused (a lagging upstream mirror cannot roll
   you back).
2. **Indices** — every index the Release lists for your components/architectures is
   fetched (via `by-hash` when offered, so an upstream mid-update cannot hand you
   mismatched files), verified against the Release checksums, and kept in staging.
3. **Packages** — the indices are parsed; files already on disk are checked by size
   (or hash); the rest are downloaded with checksum verification into the pool. Pool
   writes are `temp file → rename`, never in place.
4. **Publish** — only if *all* package files of the suite are in place: by-hash
   indices, then canonical indices, then `Release.gpg`, `Release`, `InRelease`.
5. **Clean** — only if every repository sharing the directory completed.

Interrupting at any point leaves the previously published state intact; partial
downloads are resumed by the next run.

## Hard-to-mirror repositories

Start with `cheval probe URL [SUITE]`. It finds the layout (classic or flat), lists
suites, components and architectures, checks whether package downloads are redirected
to another host, and prints a configuration snippet. When it fails it says why
(403 → credentials or user agent; unreachable host → proxy/firewall).

The suite and components are whatever follows the URL in the vendor's own
`deb URL SUITE COMPONENT…` line — `cheval import` reads those files directly.

**GitLab (`packages.gitlab.com`)** — the hosting backend and URL scheme changed in 2026.
For `gitlab-ee`/`gitlab-ce` the distribution codename is now part of the URL and each
distribution is its own repository (they reuse version strings with different content,
so they must not share a pool); `gitlab-runner` has one repository per OS:

```toml
[[repo]]
name = "gitlab-ee-trixie"
url  = "https://packages.gitlab.com/gitlab/gitlab-ee/debian/trixie"
suites = ["trixie"]
components = ["main"]
keyring = "/etc/cheval/keys/gitlab.gpg"   # from https://packages.gitlab.com/gpgkey/gpg.key

[[repo]]
name = "gitlab-runner-debian"
url  = "https://packages.gitlab.com/runner/gitlab-runner/debian"
suites = ["trixie", "bookworm"]
components = ["main"]
keyring = "/etc/cheval/keys/gitlab.gpg"
```

Package downloads are redirected to Google Cloud Storage
(`storage.googleapis.com/packages-ops`): allow that host in your proxy/firewall, or
downloads fail with 503s. cheval follows the redirect and never forwards credentials to
it. The official procedure is documented at <https://docs.gitlab.com/install/mirror/>.
The full `gitlab-ee` history is very large; trim it with `exclude_paths`.

**Flat repositories** (NVIDIA CUDA, many vendor and OBS repositories; `deb URL /` or
`deb URL ./`): use a suite ending in `/`.

```toml
[[repo]]
name = "cuda"
url  = "https://developer.download.nvidia.com/compute/cuda/repos/ubuntu2404/x86_64"
suites = ["./"]
keyring = "/etc/cheval/keys/cuda-archive-keyring.gpg"
```

Flat repositories without any `Release` file are mirrored from their bare `Packages`
index with a warning (nothing can be authenticated) unless `verify = "require"`.

**Servers that reject unknown clients** (403 on everything): `user_agent = "apt"`.

**Object-store backed repositories** (S3/GCS/Azure, packagecloud, Artifactory, Nexus):
missing optional files answer 403 instead of 404 and file names need strict escaping;
both are handled. For an index or package that is listed but really gone upstream, add
a regex to `ignore_missing` so the suite can still be published.

**Authenticated repositories** — `[repo.auth]`: `username` + `password` /
`password_env` / `password_file` (HTTP Basic), `bearer = true` or `bearer_token`
(Bearer), arbitrary `headers`, `client_cert` (mutual TLS). `https://user:pass@host/…`
URLs work too. Ubuntu Pro (ESM) repositories use Basic auth with the user name
`bearer` and the per-service token from `/etc/apt/auth.conf.d/90ubuntu-advantage`.
Secrets are only ever sent to the repository's own scheme/host/port.

**Proxies and TLS inspection** — `http_proxy`/`https_proxy`/`no_proxy` are honoured,
or set `global.proxy`. Add your inspection CA with `global.ca_bundle`.

**Established channels when HTTP mirroring is not the answer**

* Debian and Ubuntu officially recommend `rsync`/`ftpsync` (Debian) for *full public*
  mirrors; cheval targets partial, private mirrors over HTTP(S).
* Ubuntu Pro has an official air-gap path (`pro` airgapped/`contracts` tooling) if you
  may not copy ESM pockets yourself.
* Vendors with licence-gated repositories (Red Hat style entitlement, NVIDIA
  enterprise, etc.) usually provide offline bundles or a satellite product; mirror
  those only within your licence.
* For a pull-through cache rather than a full mirror, `apt-cacher-ng` or a repository
  manager (Nexus, Artifactory, Pulp, aptly) may fit better.

## Ubuntu release upgrades (`do-release-upgrade`)

A release upgrade needs more than the target release's packages, and Release files list
none of it. Since 0.9.1 cheval mirrors the supporting files:

- **The upgrade tool.** `do-release-upgrade` downloads
  `dists/<target>-updates/main/dist-upgrader-all/current/<target>.tar.gz`, its `.gpg`
  signature and the release announcements. For archives whose Release says
  `Origin: Ubuntu`, cheval fetches that directory for every suite that has one
  (`release_upgrader = false` switches it off; `true` forces it for other archives). With
  a keyring, the tool must match its signature, as the client will demand; a tool that
  does not fails the run and the mirrored copy stays.
- **The meta-release files.** `https://changelogs.ubuntu.com/meta-release` and
  `meta-release-lts` tell a system that a newer release exists and where its tool is.
  Nothing lists or signs them, so a `files` entry takes them by name with `unlisted`:

  ```toml
  [[repo]]
  name     = "ubuntu-meta-release"
  format   = "files"
  url      = "https://changelogs.ubuntu.com/"
  unlisted = ["meta-release", "meta-release-lts"]
  ```

  `unlisted` files are refetched every run and rest on the HTTPS connection alone, so
  `verify = "require"` refuses them. An empty or missing file fails the run and keeps
  the mirrored copy.
- **The target release.** Mirror its base suite and `-updates`, `-security` and
  `-backports` with every component the clients use (the tool expects main, restricted,
  universe and multiverse), and `i386` too if clients have it as a foreign architecture.

On the serving side, clients ask `archive.ubuntu.com`, `security.ubuntu.com` (the
`-security` suites; the same tree) and `changelogs.ubuntu.com` (over HTTPS).
[`examples/ubuntu-release-upgrades.toml`](examples/ubuntu-release-upgrades.toml) and
[`examples/apache-ubuntu-upgrades.conf`](examples/apache-ubuntu-upgrades.conf) show both
halves for a network whose DNS points those names at the mirror. Without such DNS, set
`URI` and `URI_LTS` in `/etc/update-manager/meta-release` on the clients and rewrite the
host names inside the meta-release files.

Not mirrored: the Snap Store. The upgrader warns when it cannot reach it and carries on
if told to; packages that the new release ships only as snaps are then not replaced.

## RPM repositories and ISOs (experimental)

A `[[repo]]` entry with `format = "rpm"` mirrors a yum/dnf repository; `format = "files"`
mirrors a folder of files listed in a checksum file, such as installer ISOs. They share
everything else with APT entries: the run, the TUI, status streams, cleanup, snapshots,
bundles and `ingest`. [`examples/rpm-targets.toml`](examples/rpm-targets.toml) (installed
under `/usr/share/doc/cheval/examples/`) covers Rocky 9, CentOS Stream 8 and 9, the
CentOS 6 and 7 vaults, EPEL 6 to 9, and their DVD ISOs.

```toml
[[repo]]
name     = "rocky"
format   = "rpm"
url      = "https://dl.rockylinux.org/pub/rocky/{release}/{repo}/{arch}/os/"
releases = ["9"]
repos    = ["BaseOS", "AppStream", "CRB"]
arches   = ["x86_64"]                       # RPM names, not Debian's (amd64)
keyring  = "/etc/cheval/keys/rocky"         # checks repomd.xml.asc

[[repo]]
name      = "rocky-isos"
format    = "files"
url       = "https://dl.rockylinux.org/pub/rocky/{release}/isos/{arch}/"
releases  = ["9"]
arches    = ["x86_64"]
checksums = ["CHECKSUM"]                    # GNU (`hash  name`) or BSD (`SHA256 (name) = hash`)
signature = "CHECKSUM.asc"                  # detached or clear-signed
include   = ["Rocky-9-latest-x86_64-dvd.iso"]
keyring   = "/etc/cheval/keys/rocky"
```

- **One entry, several repositories.** `{release}`, `{repo}` and `{arch}` in `url` are
  filled from `releases`, `repos` and `arches`; `cheval check` lists what an entry expands
  to and where each lands (`mirror/<host>/<path>`, as for APT).
- **Mirrored verbatim.** Every file `repodata/repomd.xml` lists is fetched and checked
  (primary, filelists, other and their SQLite forms, comps, modules, updateinfo, zchunk);
  packages are checked against `primary.xml`. Source packages are skipped;
  `include_packages`, `exclude_packages` and `exclude_paths` work as for APT.
- **Trust.** `repomd.xml.asc` is checked with `keyring` when upstream publishes it.
  Repositories that do not sign `repomd.xml` (EPEL, Fedora) can be checked against a
  Fedora `metalink` instead. Without either, HTTPS is the only protection and cheval
  says so. `verify = "require"` refuses to go on without a keyring or metalink.
- **Consistent for clients.** Packages are fetched first; then the metadata, the
  signature, and `repomd.xml` last. A repository with a package that could not be fetched
  keeps its previous state. The previous generation of metadata stays one more run, so
  a client that read the old `repomd.xml` a moment earlier still finds its files.
- **Failures stay contained.** Each repository of an entry is published or kept on its
  own; a broken RPM repository does not stop APT repositories in the same run.
- **ISOs.** Files are picked with `include` (`*` and `?`); a pattern that matches nothing
  is an error. Identical files (Rocky's `latest` and versioned names) are stored once as
  hard links. When upstream replaces a file under the same name, the new one is fetched
  and swapped in when complete; the checksum lists are mirrored beside the files.
- **Clients.** `cheval sources --base-url http://mirror.lan` prints a yum `.repo` stanza
  per repository. Apache and nginx serve RPM trees as they are; zchunk metadata needs
  HTTP range requests, which both support by default.
- **Commands.** `probe URL` recognises an RPM repository or a checksum-listed folder and
  suggests an entry; `verify` (`--full`) checks RPM and ISO trees offline.

Not yet: per-package RPM signature checks (clients check them on install), RHEL
(entitlement certificates), and `.rpm` packages of cheval itself.

## Package registries: crates.io, Go, Maven (experimental)

Registries are far too large to mirror whole (crates.io is about 400 GB, Maven Central
several TB), so these entries mirror **a chosen set of packages and everything they
depend on**. `packages` names what you want and is followed through its dependencies;
`lockfiles` give exact versions (`Cargo.lock`, `go.sum`, `mvn dependency:list` output)
and need no closure. [`examples/registries.toml`](examples/registries.toml) has one
entry of each.

```toml
[[repo]]
name      = "crates-io"
format    = "crates"
url       = "https://index.crates.io/"          # sparse index; crate files: static.crates.io
packages  = ["serde", "tokio@1.40", "reqwest@=0.12.9"]
lockfiles = ["/srv/cheval/locks/app/Cargo.lock"]

[[repo]]
name      = "go-proxy"
format    = "go"
url       = "https://proxy.golang.org/"
packages  = ["golang.org/x/net@latest", "github.com/spf13/cobra@v1.8.1"]
lockfiles = ["/srv/cheval/locks/svc/go.sum"]

[[repo]]
name      = "maven-central"
format    = "maven"
url       = "https://repo.maven.apache.org/maven2/"
packages  = ["org.slf4j:slf4j-api:2.0.13", "com.google.guava:guava:latest"]
lockfiles = ["/srv/cheval/locks/app/dependency-list.txt"]
```

- **Same host names, stock clients.** Files land under `mirror/<host>/` exactly as the
  upstream serves them. On a network whose DNS points `index.crates.io`,
  `static.crates.io`, `proxy.golang.org` and `repo.maven.apache.org` at the mirror server
  (a response policy zone, for example), cargo, go and mvn work unchanged: give each name
  an HTTPS virtual host with a certificate the clients trust.
  [`examples/apache-registries.conf`](examples/apache-registries.conf) has the four
  Apache virtual hosts. Without such DNS, `cheval sources` prints client settings
  (cargo source replacement, `GOPROXY`, a Maven `<mirror>`).
- **crates.** The newest non-yanked version matching each requirement, then its normal,
  build, optional and target-specific dependencies (cargo's resolver reads them all; for
  every platform). Crate files are checked against the index's SHA-256. Index files are
  rewritten to list **only mirrored versions**, so resolution never picks a version the
  mirror does not have; `config.json` is copied as it is and published last.
- **Go.** `go.sum` lines are checked against their `h1:` hashes (the zip and the
  `go.mod`). `packages` (`module@version`, `@latest`) follow `require` lines through every
  reachable `go.mod` and take the zip of the version minimal version selection picks;
  `@v/list` lists the mirrored release versions. The checksum database (`sum.golang.org`)
  is not mirrored: clients need a complete `go.sum`, or `GOSUMDB=off` (or `GONOSUMDB`).
- **Maven.** The POM, the artifact and their `.sha1` (checked), parent POMs and imported
  BOMs, compile and runtime dependencies with exclusions, optional flags and dependency
  management applied; `maven-metadata.xml` lists the mirrored versions. Build plugins
  are artifacts too: add the output of `mvn dependency:resolve-plugins` to `lockfiles`.
- **Additive and consistent.** A version, once mirrored, stays (and stays listed) until
  its files are deleted, so older lock files keep working. Listings (index files,
  `@v/list`, `maven-metadata.xml`) are published after every file they name is in place;
  if a download fails they are not replaced.
- **Everywhere else.** The run, the TUI, status streams, `verify` (`--full` hashes every
  crate, zip and jar), `check`, bundles (`--only` carries both crates.io host
  directories), snapshots and `ingest` handle these entries like any other.

Not yet: Rust toolchains (`static.rust-lang.org`), the Go checksum database, Maven
version ranges and profiles (a dependency only reachable through them is reported, not
followed), and Gradle-only metadata beyond `.module` files.

## Python packages from PyPI (planning only, so far)

PyPI is tens of TB and cannot be mirrored whole, so `format = "pypi"` takes it by rule:

- **Which projects:** those on a download ranking, by default the public list of the
  15,000 most-downloaded projects, which cheval fetches each run (`ranking`, `top`). Plus
  `packages` and the pinned requirements in `lockfiles`; minus `block`, by default the large
  AI/ML frameworks (torch, tensorflow, the CUDA wheels and the like).
- **Which releases:** stable, not yanked, uploaded at least `min_age_days` ago (default
  30); for each client Python version the newest `keep_versions` (default 3) it can
  install. A Python that newer releases dropped keeps the last ones that supported it.
- **Which files:** wheels that fit `python` (default `>=3.10`) and `platforms` (default
  `x86_64`, glibc): pure-Python, CPython and stable-ABI wheels. The source archive only for
  a release no wheel serves (`sdists = "fallback"`; also `"all"` and `"never"`).

In this version the entry only plans: `cheval sync --dry-run` reads the ranking and every
project page and reports projects, releases, files and bytes, the largest projects, and
what is source-only or missing, so the rules can be settled before anything is
downloaded. A real run refuses. Following dependencies and writing the mirror's own index
come next. See [`examples/pypi.toml`](examples/pypi.toml).

## Serving the mirror

Any static web server works; point it at `mirror_path` (or at a snapshot):

```nginx
server {
    listen 80;
    root /srv/cheval/mirror;
    autoindex on;
}
```

Fuller sites (read-only, never serve cheval's own or half-written files, cache headers
that keep clients from holding stale `InRelease`) are in
[`examples/apache-cheval.conf`](examples/apache-cheval.conf) (Apache 2.4; also stops
Debian's defaults from re-encoding `.gz` files) and
[`examples/nginx-cheval.conf`](examples/nginx-cheval.conf), installed under
`/usr/share/doc/cheval/examples/`. Clients use the upstream host and path
under your server, e.g. `deb http://mirror.lan/archive.ubuntu.com/ubuntu noble main`.

`cheval sources --base-url http://mirror.lan` prints matching client entries. Clients
keep verifying the **original** archive signatures: the mirror is byte-identical, so no
re-signing and no `trusted=yes` is needed.

## Snapshots — repeatable states

```sh
cheval snapshot create 2026-11-patchday     # hard links: instant, no extra space
cheval snapshot list
```

Published files are never modified in place, so a snapshot is a frozen, exact state of
every repository. Serve `snapshots/<name>/` to pin clients to it, or promote
dev → test → prod by switching a symlink.

## Offline / air-gapped networks

```sh
# once: a signing key. The secret half stays on the connected side.
cheval bundle keygen /etc/cheval/bundle-signing.key
#   connected side, cheval.toml:   [bundle]  signing_key  = "/etc/cheval/bundle-signing.key"
#   isolated side,  cheval.toml:   [bundle]  trusted_keys = ["/etc/cheval/bundle-keys"]
#   (put bundle-signing.key.pub in that directory, carried over by a path you trust)

# connected side
cheval sync
cheval bundle create /media/usb/2026-11-13.tar     # first time: full; later: only changes
#   writes 2026-11-13.tar, .tar.sha256 and .tar.sig: carry all three

# isolated side (same cheval.toml, or --to DIR --trusted-key FILE)
cheval bundle apply /media/usb/2026-11-13.tar    # progress with time left on stderr; --no-progress to silence
cheval verify --full
```

**Signed bundles (since 0.9.0).** A bundle replaces files in the mirror it is applied to,
signed indices included, so the isolated side is exactly as trustworthy as the bundles it
takes. `bundle create` signs each bundle (Ed25519, over the SHA-256 of the whole file)
and writes `NAME.sig` beside it. `bundle apply` and `ingest` apply a bundle only when
that signature verifies with a key listed in `trusted_keys`, and check it before
anything is written. The `.sha256` file only says the transfer was complete; anyone can
write one.

- A bundle without a signature, with a signature by an unknown key, or changed after
  signing is refused. To take unsigned bundles from a sender older than 0.9.0, say so on
  the receiving side: `--allow-unsigned`, or `allow_unsigned = true` in `[bundle]`.
  **Upgrading:** a 0.9.0 receiver refuses the unsigned bundles it took before, until
  one of the two is set up.
- Keys are one line of text. `trusted_keys` takes files or directories of `*.pub`
  files, so a key is rotated by adding the new `.pub`, switching the sender, and
  removing the old one. The key id is printed by `keygen`, by `bundle create` and when
  `ingest` starts: compare them.
- The secret key must be readable by its owner only (`chmod 600`); cheval refuses it
  otherwise.

Bundles are tar files ordered so that applying them keeps the destination
consistent, and they carry deletions. Files that are hard links of each other in the
mirror (by-hash indices, snapshots) are stored once and sent as tar link entries, which
roughly halved an Ubuntu security bundle (431 → 184 MiB). `--no-hard-links` sends full
copies instead. The baseline is `state/bundle-manifest.tsv`; keep
one `--manifest` per destination if you feed several sites. Apply bundles in order; if
one is lost, send a `--full` one.

To send single repositories, name them:

```sh
cheval bundle create /media/usb/debian.tar --only debian
cheval bundle create /media/usb/gitlab.tar --only gitlab-ee-trixie --only gitlab-runner-debian
```

- The manifest records what the destination has for the whole mirror, and each bundle
  updates only its own part. Per-repository and whole-mirror bundles can therefore be
  mixed in any order: nothing is sent twice and no change is missed.
- A per-repository bundle only writes and deletes inside that repository's directory on
  the receiving side. `bundle apply` needs no extra options.
- Repositories that share a mirror directory (two `[[repo]]` entries on the same
  upstream URL) share their `pool/`, so they must be named together; cheval says which.
- `--full --only NAME` resends all of that repository and nothing else.

`--compress` writes a multithreaded zstd stream (level 3 by default, `--compress=19` for
the smallest file). `.deb` files are already compressed, so expect a few percent at most;
it helps most with large index-heavy bundles. `bundle apply` detects compression by
itself. Bundles that contain hard links or compression need cheval 0.6.2 or later to
apply; an older cheval refuses them rather than applying them partly.

**What is inside.** A bundle is an ordinary tar file (zstd-compressed with `--compress`).
It holds the changed files at their paths below `mirror/` (`archive.ubuntu.com/ubuntu/pool/…`),
a `.cheval-bundle/info.json` header first, and a `.cheval-bundle/delete` list last. Plain
`tar -x` unpacks it, but skips the deletions, writes files in place while clients may be
reading, and checks nothing; use `bundle apply` or `ingest`.

### Through a data diode: `cheval ingest`

`bundle create` writes `NAME.sha256` beside each bundle and numbers the bundles of each
manifest (1, 2, 3, …). On the receiving host, `cheval ingest` watches the diode's drop
folder and applies them:

```sh
# sending side, after each sync (e.g. ExecStartPost, or a timer after cheval.service)
cheval bundle create /srv/diode-out/mirror-$(date +%F-%H%M).tar.zst --compress

# receiving side: cheval.toml copied from the sender, base_path set for this host
systemctl edit cheval-ingest            # your drop folder; see the unit for an example
systemctl enable --now cheval-ingest    # or, from a timer: cheval ingest DROP --once
```

- **From the sender, and for this side.** A bundle is taken only when its `.sig` file
  verifies with a trusted key (see above). One whose signature has not arrived waits
  for it up to `--gap-wait`, then goes to `failed/`. Bundles are numbered per *chain*
  (one per manifest on the sending side). The first chain to arrive is the one this
  side follows; a bundle of any other chain is refused even when correctly signed, since
  its numbering says nothing about what is applied here (a bundle made for another site
  would roll this one back). When the sender does start a new chain (a new manifest),
  accept it once with `cheval ingest DROP --accept-chain ID`, or list it in
  `chains` in `[bundle]`. The record notes which key signed what.
- **Complete before used.** A bundle is taken once its SHA-256 matches its `.sha256` file.
  Without one (an older sender, or `--no-checksum-file`), once its size and time have not
  changed for `--settle` (default 2 minutes); `--require-checksum` refuses those. Names
  copy tools use while writing (`*.partial`, `*.part`, `*.tmp`, dot files) are ignored.
- **Checked before written.** Every bundle is read end to end before anything is
  written: truncation, damage, unsafe paths, links, scope. A bad one goes to `failed/`
  with a `.reason` file and changes nothing.
- **In order, once.** Bundles are applied by number, whatever order they arrive in. A
  repeat is set aside. A bundle whose predecessor is missing waits `--gap-wait` (default
  1 h), then is applied anyway; the gap is recorded and logged. Send a `--full` bundle to
  close it: a full whole-mirror bundle replaces everything before it.
- **Afterwards.** Applied bundles move to `done/` in the drop folder (newest 3 kept,
  `--keep N`), the changed repositories are verified (`--verify quick` by default;
  `full` hashes everything), and `<state>/ingest/ingest.json` records the chain position,
  gaps, the last bundle and the last verification, for monitoring.
- **Interruptions are safe.** A bundle that was being applied stays in the drop folder
  and is applied again from the start; nothing is recorded until it is complete.
- The mirror's free space is checked before each bundle; a bundle that does not fit waits.
- Without a configuration file: `cheval ingest DROP --to /srv/mirror --state DIR
  --trusted-key /etc/cheval/bundle-keys` (no verification). With `--to`, a configuration is read only when given with `-c`.

## Status reporting, daemon and data diodes

Monitoring only: this reports on the mirror, it never moves mirror content. Files still
cross an air gap as bundles (above), through the diode's own file transfer.

```
sending side                                  |diode|        receiving side

upstream ──► cheval daemon ──► local mirror on disk
               │
               ├──► HTTP API (local, read-only)
               ├──► UDP JSON   :5514 ─────────►│──► your JSON tool / SIEM
               ├──► UDP JSON   :5515 ─────────►│──► cheval status listen ──► screen + HTTP API
               └──► UDP syslog :514  ─────────►│──► your syslog server
```

Sending side, in `cheval.toml` (the example configuration has the full block):

```toml
[daemon]
schedule = "03:17"                 # or "03:17,15:17", or an interval such as "6h"

[[status.sink]]
url = "udp://diode-tx.lan:5515"    # udp:// preferred; tcp:// writes NDJSON to a proxy pair
format = "json"                    # or "syslog"
repeat = 2

[status.http]
listen = "127.0.0.1:8611"
```

```sh
cheval daemon                               # or: systemctl enable --now cheval-daemon
kill -USR1 "$(pidof cheval)"                # run now (systemctl kill -s USR1 cheval-daemon)
curl -s localhost:8611/v1/status
```

Receiving side, no configuration file needed:

```sh
cheval status listen udp://0.0.0.0:5515 --http 127.0.0.1:8611
```

On a terminal this shows a read-only progress screen; with `--no-tui` (or as
`cheval-status-listen.service`) it prints status lines. Because nothing can be asked
back across a diode, the receiver reports what it can know: time since the last message,
lost and repeated messages, and **STALE** when the sender has been silent for
`--stale-after` seconds (default 180). `--forward udp://host:port` passes accepted
messages on to another tool; `--hmac-key-file` accepts only messages signed with the
sink's `hmac_key_file`.

What to expect:

- Messages are JSON objects of type `run`, `repo`, `event`, `end` and `heartbeat`, each
  a complete snapshot of at most 1200 bytes; syslog lines are RFC 5424. The full
  reference is in [`docs/status-stream.md`](docs/status-stream.md).
- A slow, dead or unresolvable sink never delays or fails a sync. Undeliverable messages
  are dropped and counted.
- `cheval sync` reports to the same sinks during its run. The HTTP API and heartbeats
  belong to the daemon.
- The daemon takes the run lock only while a run is in flight, re-reads `cheval.toml`
  before each run, and stops cleanly on SIGTERM. Sinks, the HTTP listener and the
  schedule are read once at start.
- The HTTP API is read-only (`/v1/status`, `/v1/repos`, `/v1/events`, `/v1/stream`,
  `/healthz`, `/metrics`). It listens on loopback unless you set a token.

## Scheduling

Three ways, pick one: `cheval daemon` with `[daemon] schedule` (see above;
`cheval-daemon.service`), the systemd service and timer in [`contrib/`](contrib), or cron:

```cron
17 3 * * *  cheval -c /etc/cheval/cheval.toml sync --no-tui >/dev/null || echo "cheval failed, see /srv/cheval/log/cheval.log"
```

A lock file prevents overlapping runs.

## Filtering

`include_packages` / `exclude_packages` (regex on package names) and `exclude_paths`
(regex on index or pool paths) reduce what is downloaded. The signed indices cannot be
edited, so clients still *see* filtered packages and get a 404 when installing one —
use filters for things nobody installs (debug symbols, old kernels, other flavours).

## Limits and caveats

The [wiki](https://github.com/nc-intezra/cheval/wiki) keeps a fuller list of pitfalls and
the plans for what comes next.

* HTTP and HTTPS upstreams only (no rsync/ftp). RPM and ISO support (since
  0.8.0) and the package registries (since 0.9.0) are experimental.
* Requests go only to a repository's own URL (and, for crates, its `downloads`
  location). A redirect may lead to another host, as mirrors redirect to CDNs, but not to
  this machine or a private network (by address, or by what the name resolves to); set
  `allow_private_redirects = true` on an entry whose internal upstream redirects to
  another internal host. Behind a proxy the proxy resolves names, so only the address
  written in the redirect can be checked.
* Signature checks are cryptographic against the keys in `keyring`; key expiry and
  revocation are not evaluated — keep keyrings current.
* A package replaced upstream under the same file name is swapped atomically, but
  between that moment and the index publish old indices reference the new bytes.
  Repositories that do this habitually (GitLab) are safe when mirrored one distribution
  per repository, as shown above.
* `recheck = "size"` (default) does not notice same-size corruption of files already on
  disk; schedule an occasional `sync --recheck hash` or `verify --full`.

## Development

```sh
cargo test          # every crate: unit tests + end-to-end tests against a local fixture server
cargo clippy --all-targets
```

The code is a Cargo workspace. Lower crates never depend on higher ones:

| Crate | Holds |
|---|---|
| `crates/cheval-core` | configuration, HTTP client, hashing, OpenPGP, progress, run summary, run lock, schedules, logo |
| `crates/cheval-status` | status messages, UDP/TCP/syslog sinks, the HTTP API, `status listen` |
| `crates/cheval-apt` | the APT backend: Release and index parsing, the sync engine, verify, probe, import |
| `crates/cheval-rpm` | the RPM and files backends: repomd/primary/metalink parsing, checksum lists, sync, verify |
| `crates/cheval-registry` | the crates, go and maven backends: sparse index, GOPROXY and Maven 2 layouts, POM models, sync, verify |
| `crates/cheval-bundle` | bundles and snapshots (format-agnostic: they work on the mirror tree as files) |
| `crates/cheval-tui` | the terminal UI and the plain progress output |
| `cheval` (top level) | the binary; `daemon` and `ingest`, which tie the others together |

The top-level crate re-exports every module under its old path (`cheval::sync`,
`cheval::bundle`, …). The `cross` workflow runs the release builds (static musl for
amd64, arm64 and armhf, plus the .deb) on every push that changes code, without publishing.

The end-to-end tests cover: consistency after upstream failures, resume/retry,
corruption (upstream and local), by-hash, sources, flat and unsigned repositories,
signature enforcement (needs `gpg` to create test keys), credential handling across
redirects, hostile paths, stale/expired upstreams, cleaning rules, filters and bundles,
RPM and ISO trees, and the three registries (closures, filtered listings, checksum and
`h1:` enforcement, lock files).

## License

MIT — see [LICENSE](LICENSE).

## Artwork

The picture at the top was modelled and rendered in Blender 5.2 by
[`assets/art/cheval_woodcut.py`](assets/art/cheval_woodcut.py): a metaball horse, curve
mane and tail, and a cheval mirror, drawn with one engraving shader and inverted-hull
outlines so the reflection is engraved too. To render it again (Blender 4.0 or newer):

```sh
blender -b --factory-startup -P assets/art/cheval_woodcut.py -- --out render
```

That writes the 1600×1000 still (`cheval.png`, also in
[`assets/cheval-woodcut.png`](assets/cheval-woodcut.png)) and a 24-frame loop
(`render/loop/`) that becomes the animated GIF.
