//! Who made a bundle: Ed25519 signatures over a bundle's SHA-256, kept beside it.
//!
//! A bundle replaces files in the mirror it is applied to, signed indices included, so a
//! mirror behind an air gap is exactly as trustworthy as the bundles it takes. The checksum
//! file (`NAME.sha256`) only says the transfer was complete; anyone can write one. The
//! signature file (`NAME.sig`) says which key made the bundle:
//!
//! ```text
//! cheval-bundle-signature v1
//! key 3f9a1c0d2b4e5f67
//! sha256 <64 hex digits: the bundle file>
//! ed25519 <128 hex digits>
//! end
//! ```
//!
//! The signature covers the bundle's SHA-256 and so every byte of it: content, deletion
//! list, chain id and sequence number. Keys are one line of text each, made by
//! `cheval bundle keygen`; the receiving side is given the public half out of band.
use anyhow::{Context, Result, bail};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use std::path::{Path, PathBuf};

const PUBLIC_TAG: &str = "cheval-bundle-key";
const SECRET_TAG: &str = "cheval-bundle-secret-key";
const SIG_HEAD: &str = "cheval-bundle-signature v1";

/// What is signed: a fixed label, so a signature can never be mistaken for one over
/// anything else, then the bundle's SHA-256 in hex.
fn message(sha256_hex: &str) -> Vec<u8> {
    format!("{SIG_HEAD}\n{}\n", sha256_hex.to_ascii_lowercase()).into_bytes()
}

fn key_id(key: &VerifyingKey) -> String {
    let d = <sha2::Sha256 as sha2::Digest>::digest(key.as_bytes());
    hex::encode(&d[..8])
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    hex::decode(s).ok()?.try_into().ok()
}

/// `NAME.sig` beside a bundle.
pub fn sig_path(bundle: &Path) -> PathBuf {
    let mut p = bundle.as_os_str().to_owned();
    p.push(".sig");
    PathBuf::from(p)
}

/// The public half: what a receiving side trusts.
#[derive(Clone)]
pub struct PublicKey {
    /// Short name of the key: the first 16 hex digits of its SHA-256.
    pub id: String,
    pub comment: String,
    key: VerifyingKey,
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PublicKey({} {})", self.id, self.comment)
    }
}

impl PublicKey {
    /// The one-line text form.
    pub fn to_line(&self) -> String {
        let c = if self.comment.is_empty() { String::new() } else { format!(" {}", self.comment) };
        format!("{PUBLIC_TAG} ed25519 {}{c}", hex::encode(self.key.as_bytes()))
    }

    fn parse_line(line: &str) -> Result<PublicKey> {
        let mut f = line.split_whitespace();
        match (f.next(), f.next(), f.next().and_then(hex32)) {
            (Some(PUBLIC_TAG), Some("ed25519"), Some(bytes)) => {
                let key = VerifyingKey::from_bytes(&bytes).context("not a valid Ed25519 public key")?;
                if key.is_weak() {
                    bail!("a weak (small-order) Ed25519 key is not accepted");
                }
                Ok(PublicKey { id: key_id(&key), comment: f.collect::<Vec<_>>().join(" "), key })
            }
            (Some(SECRET_TAG), ..) => bail!("this is a secret key; give the receiving side the .pub file"),
            _ => bail!("not a cheval bundle key (expected `{PUBLIC_TAG} ed25519 <64 hex digits> [comment]`)"),
        }
    }
}

/// Public keys in a file (one per line; `#` comments), or in every `*.pub` file of a directory.
pub fn load_public_keys(path: &Path) -> Result<Vec<PublicKey>> {
    let mut files = Vec::new();
    if path.is_dir() {
        for e in std::fs::read_dir(path).with_context(|| format!("reading {}", path.display()))? {
            let p = e?.path();
            if p.extension().is_some_and(|x| x == "pub") && p.is_file() {
                files.push(p);
            }
        }
        files.sort();
    } else {
        files.push(path.to_path_buf());
    }
    let mut keys = Vec::new();
    for f in files {
        let text = std::fs::read_to_string(&f).with_context(|| format!("reading bundle key {}", f.display()))?;
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            keys.push(PublicKey::parse_line(line).with_context(|| format!("{} line {}", f.display(), n + 1))?);
        }
    }
    Ok(keys)
}

/// The secret half: stays on the sending side.
pub struct SecretKey {
    key: SigningKey,
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretKey({})", self.public("").id) // never the key itself
    }
}

impl SecretKey {
    pub fn generate() -> Result<SecretKey> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|e| anyhow::anyhow!("no random numbers from the system: {e}"))?;
        let key = SigningKey::from_bytes(&seed);
        seed.fill(0);
        Ok(SecretKey { key })
    }

    pub fn public(&self, comment: &str) -> PublicKey {
        let key = self.key.verifying_key();
        PublicKey { id: key_id(&key), comment: comment.split_whitespace().collect::<Vec<_>>().join(" "), key }
    }

    /// Read a key file. It must be private to its owner: a key others can read signs for them too.
    pub fn load(path: &Path) -> Result<SecretKey> {
        let what = || format!("bundle signing key {}", path.display());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let mode = std::fs::metadata(path).with_context(what)?.mode();
            if mode & 0o077 != 0 {
                bail!("{} is readable by others (mode {:o}); run `chmod 600` on it", what(), mode & 0o777);
            }
        }
        let text = std::fs::read_to_string(path).with_context(what)?;
        let line = text.lines().map(str::trim).find(|l| !l.is_empty() && !l.starts_with('#')).unwrap_or("");
        let mut f = line.split_whitespace();
        match (f.next(), f.next(), f.next().and_then(hex32)) {
            (Some(SECRET_TAG), Some("ed25519"), Some(seed)) => Ok(SecretKey { key: SigningKey::from_bytes(&seed) }),
            (Some(PUBLIC_TAG), ..) => bail!("{} is a public key; signing needs the secret key file", what()),
            _ => bail!("{} is not a cheval bundle signing key", what()),
        }
    }

    /// Write the key to `path` (mode 0600, never over an existing file) and its public half
    /// to `path.pub`.
    pub fn save(&self, path: &Path, comment: &str) -> Result<PathBuf> {
        let mut pub_path = path.as_os_str().to_owned();
        pub_path.push(".pub");
        let pub_path = PathBuf::from(pub_path);
        if pub_path.exists() {
            bail!("{} already exists; refusing to overwrite a key", pub_path.display());
        }
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o
            .open(path)
            .with_context(|| format!("creating {} (an existing key is never overwritten)", path.display()))?;
        use std::io::Write;
        writeln!(f, "# cheval bundle signing key {}. Keep it on the sending side only.", self.public("").id)?;
        writeln!(f, "{SECRET_TAG} ed25519 {}", hex::encode(self.key.to_bytes()))?;
        f.sync_all()?;
        std::fs::write(&pub_path, format!("{}\n", self.public(comment).to_line()))
            .with_context(|| format!("writing {}", pub_path.display()))?;
        Ok(pub_path)
    }

    /// The text of the signature file for a bundle with this SHA-256.
    pub fn sign(&self, sha256_hex: &str) -> String {
        let sig = self.key.sign(&message(sha256_hex));
        format!(
            "{SIG_HEAD}\nkey {}\nsha256 {}\ned25519 {}\nend\n",
            self.public("").id,
            sha256_hex.to_ascii_lowercase(),
            hex::encode(sig.to_bytes())
        )
    }
}

/// A signature file, read but not yet checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    pub key_id: String,
    pub sha256: String,
    sig: Vec<u8>,
}

/// Read `NAME.sig`. `Ok(None)`: there is none, or it has not arrived completely (no `end`
/// line yet). A complete file that is not a signature is an error.
pub fn read_signature(path: &Path) -> Result<Option<Signature>> {
    let text = match std::fs::read(path) {
        Ok(t) if t.len() > 4096 => bail!("{} is too large to be a signature file", path.display()),
        Ok(t) => String::from_utf8_lossy(&t).into_owned(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    if !text.lines().any(|l| l.trim() == "end") {
        return Ok(None);
    }
    let bad = || format!("{} is not a cheval bundle signature", path.display());
    let mut lines = text.lines().map(str::trim);
    if lines.next() != Some(SIG_HEAD) {
        bail!("{}", bad());
    }
    let (mut key_id, mut sha256, mut sig) = (None, None, None);
    for l in lines {
        match l.split_once(' ') {
            Some(("key", v)) => key_id = Some(v.trim().to_ascii_lowercase()),
            Some(("sha256", v)) => sha256 = Some(v.trim().to_ascii_lowercase()),
            Some(("ed25519", v)) => sig = hex::decode(v.trim()).ok(),
            _ => {}
        }
    }
    match (key_id, sha256, sig) {
        (Some(key_id), Some(sha256), Some(sig))
            if sig.len() == 64 && sha256.len() == 64 && sha256.bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            Ok(Some(Signature { key_id, sha256, sig }))
        }
        _ => bail!("{}", bad()),
    }
}

/// What the receiving side accepts.
#[derive(Debug, Clone, Default)]
pub struct Trust {
    pub keys: Vec<PublicKey>,
    /// Apply bundles without a signature too.
    pub allow_unsigned: bool,
}

impl Trust {
    /// Keys from files or directories of `*.pub` files.
    pub fn load(paths: &[PathBuf], allow_unsigned: bool) -> Result<Trust> {
        let mut keys: Vec<PublicKey> = Vec::new();
        for p in paths {
            let found = load_public_keys(p)?;
            if found.is_empty() {
                bail!("no bundle keys in {}", p.display());
            }
            for k in found {
                if !keys.iter().any(|x| x.id == k.id) {
                    keys.push(k);
                }
            }
        }
        Ok(Trust { keys, allow_unsigned })
    }

    /// Accept anything: for callers that have authenticated the bundle some other way.
    pub fn unsigned() -> Trust {
        Trust { keys: Vec::new(), allow_unsigned: true }
    }

    /// Decide about a bundle whose SHA-256 is `sha256_hex`, given its signature file (if
    /// any). `Ok(Some(key))`: signed by that trusted key. `Ok(None)`: not authenticated, and
    /// this side allows that. A signature that is present is never ignored when there are
    /// keys to check it with: a bad one is an error even where unsigned bundles are allowed.
    pub fn authenticate(&self, sig: Option<&Signature>, sha256_hex: &str) -> Result<Option<&PublicKey>> {
        let Some(sig) = sig else {
            if self.allow_unsigned {
                return Ok(None);
            }
            bail!(
                "the bundle is not signed (no .sig file beside it). Sign bundles on the sending side \
                 (`cheval bundle keygen`, then `signing_key` in [bundle]), or allow unsigned bundles here \
                 (`--allow-unsigned`, or `allow_unsigned = true` in [bundle])"
            );
        };
        if self.keys.is_empty() {
            if self.allow_unsigned {
                return Ok(None);
            }
            bail!(
                "the bundle is signed by key {}, but this side has no trusted keys: copy the sender's .pub file \
                 here and name it with `--trusted-key` or `trusted_keys` in [bundle]",
                sig.key_id
            );
        }
        if !sig.sha256.eq_ignore_ascii_case(sha256_hex) {
            bail!("the signature file is for different content (another bundle, or this one was altered)");
        }
        let Some(key) = self.keys.iter().find(|k| k.id == sig.key_id) else {
            let known: Vec<&str> = self.keys.iter().map(|k| k.id.as_str()).collect();
            bail!(
                "the bundle is signed by key {}, which is not trusted here (trusted: {})",
                sig.key_id,
                known.join(", ")
            );
        };
        let s = ed25519_dalek::Signature::from_slice(&sig.sig).context("malformed signature")?;
        key.key.verify_strict(&message(sha256_hex), &s).map_err(|_| {
            anyhow::anyhow!("the signature does not verify with key {}: the bundle is not authentic", key.id)
        })?;
        Ok(Some(key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_round_trip_and_stay_private() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("site.key");
        let sk = SecretKey::generate().unwrap();
        let pub_path = sk.save(&path, "  site A\n sender ").unwrap();
        assert!(sk.save(&path, "").is_err(), "a key is never overwritten");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(SecretKey::load(&path).unwrap_err().to_string().contains("chmod 600"));
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let again = SecretKey::load(&path).unwrap();
        let keys = load_public_keys(&pub_path).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].id, again.public("").id);
        assert_eq!(keys[0].comment, "site A sender");
        assert_eq!(keys[0].id.len(), 16);
        // A directory: every .pub file in it.
        assert_eq!(load_public_keys(d.path()).unwrap().len(), 1);
        // The halves are not interchangeable.
        assert!(load_public_keys(&path).unwrap_err().root_cause().to_string().contains("secret key"));
        assert!(SecretKey::load(&pub_path).is_err());
    }

    #[test]
    fn only_a_trusted_key_over_the_same_content_is_accepted() {
        let d = tempfile::tempdir().unwrap();
        let (a, b) = (SecretKey::generate().unwrap(), SecretKey::generate().unwrap());
        let digest = "ab".repeat(32);
        let sig_file = d.path().join("x.tar.sig");
        std::fs::write(&sig_file, a.sign(&digest)).unwrap();
        let sig = read_signature(&sig_file).unwrap().unwrap();
        let trust = |keys: Vec<PublicKey>, allow_unsigned| Trust { keys, allow_unsigned };

        let t = trust(vec![a.public("a")], false);
        assert_eq!(t.authenticate(Some(&sig), &digest).unwrap().unwrap().id, a.public("").id);
        assert_eq!(t.authenticate(Some(&sig), &digest.to_uppercase()).unwrap().unwrap().id, a.public("").id);
        // Other content, another key, no signature, no keys.
        assert!(t.authenticate(Some(&sig), &"cd".repeat(32)).is_err());
        assert!(trust(vec![b.public("b")], false).authenticate(Some(&sig), &digest).is_err());
        assert!(t.authenticate(None, &digest).unwrap_err().to_string().contains("not signed"));
        assert!(
            trust(vec![], false).authenticate(Some(&sig), &digest).unwrap_err().to_string().contains("no trusted keys")
        );
        // Allowing unsigned bundles never excuses a signature that is wrong.
        assert!(trust(vec![a.public("a")], true).authenticate(None, &digest).unwrap().is_none());
        assert!(trust(vec![b.public("b")], true).authenticate(Some(&sig), &digest).is_err());
        assert!(trust(vec![], true).authenticate(Some(&sig), &digest).unwrap().is_none());

        // A forged file naming the trusted key, with someone else's signature.
        let forged = b.sign(&digest).replace(&b.public("").id, &a.public("").id);
        std::fs::write(&sig_file, forged).unwrap();
        let forged = read_signature(&sig_file).unwrap().unwrap();
        assert!(t.authenticate(Some(&forged), &digest).unwrap_err().to_string().contains("does not verify"));
        // One flipped bit in the signature.
        let good = a.sign(&digest);
        let at = good.find("ed25519 ").unwrap() + 8;
        let mut bytes = good.into_bytes();
        bytes[at] = if bytes[at] == b'0' { b'1' } else { b'0' };
        std::fs::write(&sig_file, bytes).unwrap();
        assert!(t.authenticate(read_signature(&sig_file).unwrap().as_ref(), &digest).is_err());
    }

    #[test]
    fn signature_files_arrive_completely_or_not_at_all() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("x.sig");
        assert_eq!(read_signature(&p).unwrap(), None);
        let text = SecretKey::generate().unwrap().sign(&"00".repeat(32));
        std::fs::write(&p, &text[..text.len() - 5]).unwrap();
        assert_eq!(read_signature(&p).unwrap(), None, "no end line yet: still arriving");
        std::fs::write(&p, &text).unwrap();
        assert!(read_signature(&p).unwrap().is_some());
        std::fs::write(&p, "something else\nend\n").unwrap();
        assert!(read_signature(&p).is_err());
        std::fs::write(&p, format!("{SIG_HEAD}\nkey x\nsha256 zz\ned25519 00\nend\n")).unwrap();
        assert!(read_signature(&p).is_err());
    }
}
