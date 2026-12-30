//! apk.rs: Native resolver for Alpine Linux (APK) and Chimera Linux

use super::backend::{
    BackendConfig, MetadataManager, MirrorConfig, PackageFormat, PackageInfo, dynamic_metadata,
};
use anyhow::{Context, Result};

pub async fn resolve_apk(
    name: &str,
    client: &reqwest::Client,
    _config: &BackendConfig,
    mm: &MetadataManager,
    mirror: &MirrorConfig,
) -> Result<Option<PackageInfo>> {
    let mirror_name = mirror.id.clone();

    #[cfg(target_arch = "x86_64")]
    let arch = "x86_64";
    #[cfg(target_arch = "aarch64")]
    let arch = "aarch64";
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let arch = std::env::var("ARCH").unwrap_or_else(|_| "x86_64".to_string());
    let arch = arch.to_string();

    let index_url = mirror.index_url.replace("{arch}", &arch);
    let base_url = mirror.base_url.replace("{arch}", &arch);

    let records = mm
        .fetch_parsed(
            &index_url,
            client,
            super::installer::reinstalling(),
            |bytes| {
                use std::io::Read;
                let decoder = flate2::read::MultiGzDecoder::new(&bytes[..]);
                let mut archive = tar::Archive::new(decoder);
                let mut text = String::new();
                let mut found = false;

                for file in archive
                    .entries()
                    .context("Failed to read APKINDEX entries")?
                {
                    let mut file = file.context("Failed to unwrap tar entry")?;
                    if let Ok(path) = file.path() {
                        if path.to_string_lossy() == "APKINDEX" {
                            file.read_to_string(&mut text)
                                .context("Failed to read APKINDEX text")?;
                            found = true;
                            break;
                        }
                    }
                }
                if !found {
                    anyhow::bail!("APKINDEX not found in tarball");
                }
                Ok(ApkIndex::build(parse_all(&text)))
            },
        )
        .await?;

    if let Some(rec) = records.find(name) {
        let (display_name, launch_cmd) = dynamic_metadata(&rec.name, Some(&rec.desc));

        let filename = format!("{}-{}.apk", rec.name, rec.version);
        let url = format!("{}/{}", base_url.trim_end_matches('/'), filename);

        return Ok(Some(PackageInfo {
            name: rec.name.clone(),
            display_name,
            version: rec.version.clone(),
            source_mirror: Some(mirror_name),
            url,
            size: rec.size,
            launch_cmd,
            format: PackageFormat::Apk,
            filename,
            sha256: None,
            blake3: None,
            depends: rec.deps.clone(),
            provides: rec.provides.clone(),
            conflicts: rec.conflicts.clone(),
            requires_syshub: None,
            ..Default::default()
        }));
    }

    Ok(None)
}

struct ApkRecord {
    name: String,
    version: String,
    desc: String,
    size: u64,
    deps: Vec<String>,
    /// "Provides" tokens with any embedded version constraint stripped
    /// (e.g. "so:libc.musl-x86_64.so.1", "cmd:ldd").
    provides: Vec<String>,
    /// Genuine "cannot coexist with" conflicts: bare `!pkgname` entries
    /// in the `D:` field with no version operator at all. Alpine also
    /// uses *paired* `!pkg<V !pkg>V` entries to pin a subpackage to its
    /// parent's exact version (they're built and released together, so
    /// that's not a real conflict): those are deliberately excluded.
    conflicts: Vec<String>,
}

/// Strips an embedded version constraint from a dependency/provides token.
/// APKINDEX tokens look like "vim-common=9.2.0747-r0", "so:libc.so.1>=1",
/// or plain "musl": the resolvable identity is always the part before the
/// first constraint operator.
pub(crate) fn strip_constraint(tok: &str) -> &str {
    match tok.find(['=', '<', '>', '~']) {
        Some(i) => &tok[..i],
        None => tok,
    }
}

/// Version-constraint operator embedded in a dependency token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConstraintOp {
    Ge,
    Le,
    Gt,
    Lt,
    Eq,
    /// Alpine's "~=" fuzzy operator: same version prefix, not a strict order.
    Fuzzy,
}

/// Parses the version constraint embedded in a dependency/provides token,
/// if any: e.g. "vim-common=9.2.0747-r0" yields `(Eq, "9.2.0747-r0")`,
/// "so:libc.so.1>=1" yields `(Ge, "1")`; a plain "musl" (no operator)
/// yields `None`. Longer operators are checked before their single-char
/// prefixes so "libfoo>=1.2" isn't misread as "libfoo" `Gt` "=1.2".
pub(crate) fn parse_constraint(tok: &str) -> Option<(ConstraintOp, &str)> {
    for (marker, op) in [
        (">=", ConstraintOp::Ge),
        ("<=", ConstraintOp::Le),
        ("~=", ConstraintOp::Fuzzy),
        (">", ConstraintOp::Gt),
        ("<", ConstraintOp::Lt),
        ("=", ConstraintOp::Eq),
    ] {
        if let Some(i) = tok.find(marker) {
            return Some((op, &tok[i + marker.len()..]));
        }
    }
    None
}

/// Parses every package block out of a raw APKINDEX text in one pass.
fn parse_all(text: &str) -> Vec<ApkRecord> {
    let mut out = Vec::new();

    for block in text.split("\n\n") {
        let mut name = String::new();
        let mut version = String::new();
        let mut desc = String::new();
        let mut size = 0;
        let mut deps = Vec::new();
        let mut provides = Vec::new();
        let mut conflicts = Vec::new();

        for line in block.lines() {
            if line.len() < 2 {
                continue;
            }
            let (key, value) = line.split_at(2);
            match key {
                "P:" => name = value.to_owned(),
                "V:" => version = value.to_owned(),
                "T:" => desc = value.to_owned(),
                "S:" => size = value.parse().unwrap_or(0),
                "D:" => {
                    for d in value.split_whitespace() {
                        if let Some(pkg) = d.strip_prefix('!') {
                            if !pkg.contains(['<', '>', '=', '~']) {
                                conflicts.push(pkg.to_string());
                            }
                            continue;
                        }
                        deps.push(d.to_string());
                    }
                }
                "p:" => {
                    for p in value.split_whitespace() {
                        provides.push(strip_constraint(p).to_string());
                    }
                }
                _ => {}
            }
        }

        if !name.is_empty() && !version.is_empty() {
            out.push(ApkRecord {
                name,
                version,
                desc,
                size,
                deps,
                provides,
                conflicts,
            });
        }
    }

    out
}

/// Parsed APKINDEX with name and "provides" lookups built once, so resolving a
/// package is a map lookup instead of a linear scan over every record.
struct ApkIndex {
    records: Vec<ApkRecord>,
    by_name: std::collections::HashMap<String, usize>,
    by_provides: std::collections::HashMap<String, usize>,
}

impl ApkIndex {
    fn build(records: Vec<ApkRecord>) -> Self {
        let mut by_name = std::collections::HashMap::new();
        let mut by_provides = std::collections::HashMap::new();
        for (i, r) in records.iter().enumerate() {
            by_name.entry(r.name.to_ascii_lowercase()).or_insert(i);
            for p in &r.provides {
                by_provides.entry(p.to_ascii_lowercase()).or_insert(i);
            }
        }
        Self {
            records,
            by_name,
            by_provides,
        }
    }

    /// Resolves `target` two ways: a direct package-name match first, then a
    /// virtual "provides" match (e.g. "so:libncursesw.so.6"). Both prefer the
    /// earliest record in the index, as the old linear scan did.
    fn find(&self, target: &str) -> Option<&ApkRecord> {
        let base = strip_constraint(target).to_ascii_lowercase();
        self.by_name
            .get(&base)
            .or_else(|| self.by_provides.get(&base))
            .map(|&i| &self.records[i])
    }
}
