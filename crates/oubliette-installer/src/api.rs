//! The JSON the web UI speaks, and the handlers behind it.
//!
//! Every rejection carries a sentence a person can act on. That is not politeness: the
//! planner in [`oubliette_catalog`] was written to be total for the same reason, and a
//! graphical installer that reduces "this needs 3.2 GiB more than the stick has" to
//! "an error occurred" throws away the only useful part.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use oubliette_catalog::{Catalog, Encryption, ImageSource, InstallOptions, Selection};
use oubliette_manifest::BootRecipe;

use crate::http::{Request, Response};
use crate::job::{Job, JobRequest};

/// What a probed local image turned out to be.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Probed {
    /// Absolute path on the running system.
    pub path: String,
    /// Filename it will have on the stick.
    pub name: String,
    /// Size in bytes.
    pub bytes: u64,
    /// SHA-256, lowercase hex.
    pub sha256: String,
    /// Which initramfs family it belongs to.
    pub recipe: BootRecipe,
    /// As on `OsSummary`: whether a persistence container could be opened for it.
    pub supports_persistence: bool,
    /// ISO9660 volume identifier, if it has a usable one.
    pub volume_id: Option<String>,
    /// Whether it ships its own `loopback.cfg`.
    pub has_loopback_cfg: bool,
    /// Extra kernel parameters, when the image came from a catalog entry that
    /// records some.
    ///
    /// Everything else here is read out of the file, which is the point of probing
    /// after the download rather than trusting the catalog. This one cannot be: it is
    /// whatever the image's own boot configuration passes, which is curated
    /// knowledge. So it rides along, set by whoever knew where the image came from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extra_cmdline: Option<String>,
}

/// One installable system, as the UI sees it.
///
/// A shape of this crate's own rather than [`oubliette_catalog::OsEntry`] serialized
/// directly. The catalog's own field names are chosen for the TOML file people edit
/// — its list of systems is keyed `os` there — and letting that leak onto the wire
/// means the page breaks whenever the file format is tidied up. It also keeps the
/// URL out of the response, which the UI has no use for.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OsSummary {
    /// Stable id, used in selections.
    pub id: String,
    /// Display name.
    pub name: String,
    /// One line about it.
    pub description: String,
    /// Which initramfs family it belongs to.
    pub recipe: BootRecipe,
    /// Whether the menu writes a persistence entry for that family, so the page offers
    /// encryption only where a container could be opened.
    pub supports_persistence: bool,
    /// Download size.
    pub bytes: u64,
    /// When it was published, if recorded.
    pub released: Option<String>,
    /// The project's own page, if recorded.
    pub website: Option<String>,
    /// Why this entry's digest did not come from its publisher's own SHA-256 file,
    /// when it did not.
    ///
    /// Carried through to the page rather than dropped, because the one thing a
    /// person choosing an image cannot find out for themselves is how hard the
    /// check on it actually is.
    pub digest_note: Option<String>,
    /// Whether that check is weaker than a publisher-published SHA-256, or merely
    /// different. The page shows one as a caution and the other as a remark.
    pub digest_strength: Option<oubliette_catalog::DigestStrength>,
    /// What the system is for. The page turns these into filter buttons.
    pub tags: Vec<String>,
}

/// What `/api/catalog` returns.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogResponse {
    /// When the catalog was published.
    pub updated: String,
    /// The systems on offer.
    pub entries: Vec<OsSummary>,
}

/// Everything the server holds between requests.
pub struct App {
    /// The catalog of installable systems.
    pub catalog: Catalog,
    /// Probed local images, keyed by path. See [`App::probe`].
    probed: Mutex<HashMap<String, Probed>>,
    /// The install, once started. At most one per run of the installer.
    pub job: Arc<Job>,
    /// Where downloads are staged.
    pub scratch: PathBuf,
    /// What orders the vault's slots for every plan this run makes. See
    /// `oubliette_catalog::InstallOptions::slot_seed`.
    slot_seed: [u8; 32],
    /// Where the list of attached disks comes from: the running system, except in the
    /// tests of the checks that decide whether a disk may be erased, which hand in a
    /// fixture so those checks can be driven without a disk. See [`App::disks_now`].
    disks: Box<dyn Fn() -> Vec<crate::disks::Disk> + Send + Sync>,
}

/// How the UI names an image in a selection.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SourceRef {
    /// An id from the catalog.
    Catalog(String),
    /// A path the user supplied, which must already have been probed.
    Local(String),
}

/// One row of the UI's selection list.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelectionRef {
    /// Which image.
    pub source: SourceRef,
    /// How it is encrypted.
    pub encryption: Encryption,
    /// Size of its own container, when `encryption` is `per-os`.
    #[serde(default)]
    pub persistence_bytes: u64,
}

/// A whole install, as the UI posts it.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanRequest {
    /// Target device path.
    #[serde(default)]
    pub device: String,
    /// Name for the stick.
    #[serde(default = "default_name")]
    pub name: String,
    /// What to install.
    pub selections: Vec<SelectionRef>,
    /// Size of the container shared by the OSes that asked to share one.
    #[serde(default)]
    pub shared_persistence_bytes: u64,
    /// Whether to add a decoy container and a duress passphrase that opens it.
    #[serde(default)]
    pub include_duress: bool,
    /// Size of the decoy container.
    ///
    /// The duress entry has no size: it is a second passphrase for the decoy's volume,
    /// and the planner gives it zero bytes. See `ContainerSpec::opens` in the manifest
    /// crate.
    #[serde(default)]
    pub decoy_bytes: u64,
    /// Vault capacity in slots.
    #[serde(default = "default_slots")]
    pub vault_slots: usize,
    /// Device size in bytes, when planning without a real device attached.
    #[serde(default)]
    pub device_bytes: u64,
}

fn default_name() -> String {
    "oubliette".to_string()
}

fn default_slots() -> usize {
    8
}

/// What planning produced, in the shape the UI renders.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanSummary {
    /// Images to download, with their expected digests.
    pub downloads: Vec<DownloadSummary>,
    /// Total bytes of images.
    pub image_bytes: u64,
    /// Total bytes of persistence.
    pub persistence_bytes: u64,
    /// Bytes the device must have.
    pub required_bytes: u64,
    /// Device size the plan was made against.
    pub device_bytes: u64,
    /// Which container each image's persistence lives in.
    pub container_for: Vec<ImageContainer>,
    /// Containers that will be created, each needing a passphrase.
    pub containers: Vec<ContainerSummary>,
    /// Vault slots used out of the capacity.
    pub slots_used: usize,
    /// Vault capacity.
    pub slots_available: usize,
}

/// One image to fetch.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadSummary {
    /// Where from.
    pub url: String,
    /// Filename on the stick.
    pub name: String,
    /// Expected size.
    pub bytes: u64,
    /// Expected SHA-256, lowercase hex.
    ///
    /// Carried through to the UI so the digest being checked is the one shown, and
    /// so the install thread has it to hand without re-deriving which catalog
    /// entry a filename came from.
    pub sha256: String,
}

/// Which container holds an image's persistence.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageContainer {
    /// Image filename.
    pub image: String,
    /// Container name, or absent for no persistence.
    pub container: Option<String>,
}

/// A container the user must supply a passphrase for.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainerSummary {
    /// Container name, which is also the key in the passphrase map.
    pub name: String,
    /// Size in bytes.
    pub bytes: u64,
    /// Vault slot its header is sealed into.
    pub slot: usize,
    /// What the passphrase for it does, as a word the UI can label.
    pub role: &'static str,
    /// One sentence explaining the role, shown next to the passphrase field.
    pub explanation: &'static str,
}

/// Describe a container for the UI.
///
/// `holds_data` says whether an operating system's persistence lives in this
/// container, which the plan knows from its image-to-container mapping.
///
/// That distinction has to be made here, and getting it wrong is dangerous. The
/// recipe format allows exactly one container to carry the `Normal` role — the rule
/// exists so two cannot both claim to be "the" real volume — so the planner marks the
/// second and later *data* containers `Decoy` to satisfy it. They are not decoys:
/// they hold the user's real files. Labeling one "decoy" in a UI, next to the
/// sentence "hand this passphrase over", would invite someone to surrender the
/// passphrase to their own data believing it was bait.
fn describe(role: oubliette_manifest::RoleSpec, holds_data: bool) -> (&'static str, &'static str) {
    use oubliette_manifest::RoleSpec as R;
    match role {
        R::Duress => (
            "duress",
            "Opens the decoy AND erases the key material for every other container on \
             this stick. Where the overwrite reaches the medium the data is \
             unrecoverable; on flash that cannot be guaranteed. In some jurisdictions \
             triggering this is itself an offense.",
        ),
        R::ReadOnly => (
            "read-only",
            "Your real data, mounted read-only, for a machine you do not trust.",
        ),
        R::Normal => (
            "your data",
            "Your real files, settings and installed packages. This is the passphrase \
             you use day to day.",
        ),
        // The one genuine decoy is the container created for that purpose, which no
        // operating system stores its persistence in.
        R::Decoy if !holds_data => (
            "decoy",
            "A separate volume with plausible, unimportant content. Hand this \
             passphrase over if you want to comply without destroying anything.",
        ),
        R::Decoy => (
            "your data",
            "Your real files for this operating system, in a container of its own. A \
             passphrase surrendered for one container reveals nothing about the \
             others.",
        ),
    }
}

impl App {
    /// A new server state.
    pub fn new(catalog: Catalog, scratch: PathBuf) -> Self {
        let mut slot_seed = [0u8; 32];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut slot_seed);
        Self {
            catalog,
            probed: Mutex::new(HashMap::new()),
            job: Job::new(),
            scratch,
            slot_seed,
            disks: Box::new(crate::disks::current),
        }
    }

    /// The disks attached now: what the page lists, what a plan is sized against, and
    /// what an install checks its disk against, before it starts and again before the
    /// wipe. One source for all of them, so a test can stand a fixture in for it.
    pub fn disks_now(&self) -> Vec<crate::disks::Disk> {
        (self.disks)()
    }

    /// This app, seeing `disks` as everything attached.
    #[cfg(test)]
    pub(crate) fn with_disks(mut self, disks: Vec<crate::disks::Disk>) -> Self {
        self.disks = Box::new(move || disks.clone());
        self
    }

    /// Probe a local image and remember the result.
    ///
    /// Remembered because this hashes the whole file — tens of seconds for a 5 GiB
    /// image — and the UI re-plans every time a slider moves. The key includes size
    /// and modification time, so replacing the file at the same path re-probes it
    /// rather than silently reusing a stale digest.
    pub fn probe(&self, path: &Path) -> Result<Probed, String> {
        self.probe_with(path, None)
    }

    /// Probe a local image, recording extra kernel parameters alongside it.
    ///
    /// Used for a catalog download, where the entry knows something about the image
    /// that reading the image cannot tell you. The parameters are part of the cache
    /// entry, so a second probe of the same file keeps them.
    pub fn probe_with(&self, path: &Path, extra_cmdline: Option<String>) -> Result<Probed, String> {
        let meta = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
        if !meta.is_file() {
            return Err(format!("{} is not a file", path.display()));
        }
        let key = cache_key(path, &meta);
        if let Some(mut hit) = self.probed.lock().ok().and_then(|c| c.get(&key).cloned()) {
            // A cache hit from an earlier probe of the same file does not know where
            // this caller got it from, so the parameters are re-applied rather than
            // inherited. Hashing is the expensive part and that is still skipped.
            if extra_cmdline.is_some() && hit.extra_cmdline != extra_cmdline {
                hit.extra_cmdline = extra_cmdline;
                if let Ok(mut cache) = self.probed.lock() {
                    cache.insert(key, hit.clone());
                }
            }
            return Ok(hit);
        }

        let mut image = oubliette_iso::FileImage::open(path)
            .map_err(|e| format!("{} is not readable as an image: {e}", path.display()))?;
        let probe = oubliette_iso::probe(&mut image).map_err(|e| {
            format!(
                "{} does not look like a bootable ISO image: {e}",
                path.display()
            )
        })?;
        let sha256 = oubliette_iso::sha256_file(path)
            .map_err(|e| format!("could not hash {}: {e}", path.display()))?;

        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "image.iso".to_string());
        let out = Probed {
            path: path.display().to_string(),
            name,
            bytes: meta.len(),
            sha256,
            recipe: probe.recipe,
            supports_persistence: probe.recipe.supports_persistence()
                && !oubliette_manifest::refuses_persistence(extra_cmdline.as_deref()),
            volume_id: (!probe.volume_id.trim().is_empty()).then(|| probe.volume_id.clone()),
            has_loopback_cfg: probe.has_loopback_cfg,
            extra_cmdline,
        };
        if let Ok(mut cache) = self.probed.lock() {
            // Any earlier record for this path describes bytes that are no longer
            // there. Dropping it keeps one record per path, so the cache does not grow
            // by one dead entry every time someone re-exports an image, and so a future
            // reader of this map cannot find a second record to pick the wrong one of.
            cache.retain(|_, p| p.path != out.path);
            cache.insert(key, out.clone());
        }
        Ok(out)
    }

    /// A previously probed image, by the path the UI refers to it by.
    ///
    /// The lookup is by the file as it is *now* -- path, size and modification time --
    /// and not by the path alone, which was the bug here. Entries are keyed on all
    /// three, so a file replaced between two probes leaves two records under the same
    /// path, and `values().find(|p| p.path == path)` returned whichever the hash order
    /// happened to put first. The recipe would then carry the previous image's SHA-256,
    /// volume identifier and initramfs family, and all three are load-bearing: the
    /// digest is what the verification entry checks the image against, the volume
    /// identifier is what `root=live:CDLABEL=` must match exactly, and the family is
    /// the command line itself. A stick built from the wrong one of those does not
    /// boot, and the reason is nowhere on it.
    ///
    /// This is not a hypothetical path. Replacing a download that failed verification,
    /// or re-exporting an image under the same name, is ordinary; the UI refers to a
    /// local image by path for as long as the page is open, and the cache lives as long
    /// as the process.
    ///
    /// A miss is the answer, not a reason to re-probe: re-probing hashes the whole
    /// file, and this is reached from `plan`, which the page calls on every slider
    /// move. The three ways to miss are distinguished because the thing to do about
    /// them differs.
    fn probed_by_path(&self, path: &str) -> Result<Probed, String> {
        // Reported with the operating system's own reason rather than as "add it
        // again", which is no help: a file that cannot be read will not probe either,
        // and "Permission denied" or "No such file or directory" is the thing to act
        // on.
        let meta = std::fs::metadata(path).map_err(|e| format!("{path} cannot be read: {e}"))?;
        let key = cache_key(Path::new(path), &meta);
        let cache = self
            .probed
            .lock()
            .map_err(|_| format!("{path}: the probe cache is poisoned"))?;
        if let Some(hit) = cache.get(&key) {
            return Ok(hit.clone());
        }
        // An entry under a different stamp means the file was examined and has since
        // been written to. Worth saying, because "add it again" sounds like a
        // suggestion when the file is sitting right there and the user has no idea
        // anything about it changed.
        if cache.values().any(|p| p.path == path) {
            return Err(format!(
                "{path} has changed since it was examined, so what is known about it no \
                 longer describes the file. Add it again."
            ));
        }
        Err(format!("{path} has not been examined yet -- add it again"))
    }

    /// Turn the UI's selection list into the planner's.
    fn resolve(&self, req: &PlanRequest) -> Result<Vec<Selection>, String> {
        req.selections
            .iter()
            .map(|s| {
                let source = match &s.source {
                    SourceRef::Catalog(id) => ImageSource::Catalog(id.clone()),
                    SourceRef::Local(path) => {
                        let p = self.probed_by_path(path)?;
                        ImageSource::Local {
                            name: p.name,
                            bytes: p.bytes,
                            sha256: p.sha256,
                            recipe: p.recipe,
                            volume_id: p.volume_id,
                            has_loopback_cfg: p.has_loopback_cfg,
                            extra_cmdline: p.extra_cmdline,
                        }
                    }
                };
                Ok(Selection {
                    source,
                    encryption: s.encryption,
                    persistence_bytes: s.persistence_bytes,
                })
            })
            .collect()
    }

    /// Plan an install without touching anything.
    pub fn plan(&self, req: &PlanRequest) -> Result<PlanSummary, String> {
        let (plan, device_bytes) = self.plan_inner(req)?;
        Ok(summarize(&plan, device_bytes, req.vault_slots))
    }

    /// The recipe an install would use.
    ///
    /// Separate from [`App::plan`] because the install thread needs the recipe itself,
    /// and re-planning rather than carrying one across the request boundary is what
    /// keeps the container order the passphrases were matched against identical to the
    /// order provisioning uses.
    pub fn recipe_for(&self, req: &PlanRequest) -> Result<oubliette_manifest::Recipe, String> {
        Ok(self.plan_inner(req)?.0.recipe)
    }

    /// What an install would fetch, with the digest to check each download against.
    ///
    /// The planner's own `Download`, not the [`DownloadSummary`] the page is sent. They
    /// carry the same four fields, and the install used to take the digest from the
    /// summary -- which means the value deciding whether a downloaded image is
    /// installed had been through a struct that exists to be turned into JSON, and
    /// `Download::verify`, the one comparison that knows what matching means, was out
    /// of reach behind it. The summary is for the page; this is for the decision.
    pub fn downloads_for(
        &self,
        req: &PlanRequest,
    ) -> Result<Vec<oubliette_catalog::Download>, String> {
        Ok(self.plan_inner(req)?.0.downloads)
    }

    fn plan_inner(
        &self,
        req: &PlanRequest,
    ) -> Result<(oubliette_catalog::InstallPlan, u64), String> {
        let selections = self.resolve(req)?;
        let device_bytes = if req.device_bytes > 0 {
            req.device_bytes
        } else {
            self.disks_now()
                .into_iter()
                .find(|d| d.path == req.device)
                .map(|d| d.bytes)
                .ok_or_else(|| {
                    if req.device.is_empty() {
                        "choose a disk first".to_string()
                    } else {
                        format!("{} is not attached any more", req.device)
                    }
                })?
        };

        let opts = InstallOptions {
            name: req.name.clone(),
            device_bytes,
            shared_persistence_bytes: req.shared_persistence_bytes,
            include_duress: req.include_duress,
            decoy_bytes: req.decoy_bytes,
            vault_slots: req.vault_slots,
            // The same for every plan this run makes, so the preview's slots are the
            // install's. Drawn once, when the installer starts.
            slot_seed: Some(self.slot_seed),
        };
        let plan = oubliette_catalog::plan(&self.catalog, &selections, &opts)
            .map_err(|e| e.to_string())?;
        Ok((plan, device_bytes))
    }
}

/// Render a plan in the shape the UI consumes.
fn summarize(
    plan: &oubliette_catalog::InstallPlan,
    device_bytes: u64,
    slots_available: usize,
) -> PlanSummary {
    PlanSummary {
        downloads: plan
            .downloads
            .iter()
            .map(|d| DownloadSummary {
                url: d.url.clone(),
                name: d.name.clone(),
                bytes: d.bytes,
                sha256: d.sha256.clone(),
            })
            .collect(),
        image_bytes: plan.image_bytes,
        persistence_bytes: plan.persistence_bytes,
        required_bytes: plan.required_bytes(),
        device_bytes,
        container_for: plan
            .container_for
            .iter()
            .map(|(image, container)| ImageContainer {
                image: image.clone(),
                container: container.clone(),
            })
            .collect(),
        containers: plan
            .recipe
            .containers
            .iter()
            .map(|c| {
                let holds_data = plan
                    .container_for
                    .iter()
                    .any(|(_, container)| container.as_deref() == Some(c.name.as_str()));
                let (role, explanation) = describe(c.role, holds_data);
                ContainerSummary {
                    name: c.name.clone(),
                    bytes: c.bytes,
                    slot: c.slot,
                    role,
                    explanation,
                }
            })
            .collect(),
        slots_used: plan.recipe.containers.len(),
        slots_available,
    }
}

/// Build the cache key for a probed file: path, size and modification time.
fn cache_key(path: &Path, meta: &std::fs::Metadata) -> String {
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}|{}|{mtime}", path.display(), meta.len())
}

/// Route a request.
pub fn route(app: &Arc<App>, req: &Request) -> Response {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") | ("GET", "/index.html") => crate::assets::index(),
        ("GET", path) if crate::assets::is_asset(path) => crate::assets::serve(path),

        ("GET", "/api/catalog") => json_or_500(&CatalogResponse {
            updated: app.catalog.updated.clone(),
            entries: app
                .catalog
                .entries
                .iter()
                .map(|e| OsSummary {
                    id: e.id.clone(),
                    name: e.name.clone(),
                    description: e.description.clone(),
                    recipe: e.recipe,
                    supports_persistence: e.recipe.supports_persistence()
                        && !oubliette_manifest::refuses_persistence(e.extra_cmdline.as_deref()),
                    bytes: e.bytes,
                    released: e.released.clone(),
                    website: e.website.clone(),
                    digest_note: e.digest_note.clone(),
                    digest_strength: e.digest_strength,
                    tags: e.tags.clone(),
                })
                .collect(),
        }),
        ("GET", "/api/disks") => json_or_500(&app.disks_now()),

        ("POST", "/api/probe") => match parse::<ProbeRequest>(&req.body) {
            Ok(body) => match app.probe(Path::new(&body.path)) {
                Ok(p) => json_or_500(&p),
                Err(why) => Response::error(422, &why),
            },
            Err(why) => Response::error(400, &why),
        },

        ("POST", "/api/plan") => match parse::<PlanRequest>(&req.body) {
            Ok(body) => match app.plan(&body) {
                Ok(summary) => json_or_500(&summary),
                Err(why) => Response::error(422, &why),
            },
            Err(why) => Response::error(400, &why),
        },

        ("POST", "/api/install") => match parse::<JobRequest>(&req.body) {
            Ok(body) => match crate::job::start(app, body) {
                Ok(()) => Response::json(200, br#"{"started":true}"#.to_vec()),
                Err(why) => Response::error(409, &why),
            },
            Err(why) => Response::error(400, &why),
        },

        ("GET", "/api/progress") => Response::events(Box::new(app.job.progress.follow())),
        ("GET", "/api/state") => json_or_500(&app.job.state()),

        ("GET" | "POST", _) => Response::error(404, "no such endpoint"),
        _ => Response::error(405, "method not allowed"),
    }
}

/// What `/api/probe` takes.
#[derive(Debug, serde::Deserialize)]
struct ProbeRequest {
    /// Path to an image on the running system.
    path: String,
}

/// Parse a JSON body, turning serde's message into something a person can read.
fn parse<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, String> {
    serde_json::from_slice(body).map_err(|e| format!("could not read the request: {e}"))
}

/// Serialize a response, or report the failure rather than panicking.
fn json_or_500<T: serde::Serialize>(value: &T) -> Response {
    match serde_json::to_vec(value) {
        Ok(bytes) => Response::json(200, bytes),
        Err(e) => Response::error(500, &format!("could not build the response: {e}")),
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test that cannot assert is not a test"
)]
mod tests {
    use super::*;

    fn catalog() -> Catalog {
        Catalog {
            format_version: oubliette_catalog::CATALOG_FORMAT_VERSION,
            updated: "2026-10-04".into(),
            signature_url: None,
            entries: vec![oubliette_catalog::OsEntry {
                id: "fedora".into(),
                name: "Fedora Workstation".into(),
                description: "d".into(),
                recipe: BootRecipe::Dracut,
                url: "https://example.invalid/fedora.iso".into(),
                bytes: 2 * 1024 * 1024 * 1024,
                sha256: "a".repeat(64),
                volume_id: Some("FEDORA".into()),
                has_loopback_cfg: false,
                website: None,
                released: None,
                digest_note: None,
                digest_strength: None,
                tags: vec!["desktop".into()],
                openpgp: None,
                extra_cmdline: None,
                checksum_url: None,
            }],
        }
    }

    /// The same catalog with a second operating system in it.
    ///
    /// Needed because a plan built from one selection cannot produce a second
    /// data-holding container, and that is the case the `holds_data` guard exists for.
    fn catalog_with_two() -> Catalog {
        let mut c = catalog();
        let mut second = c.entries[0].clone();
        second.id = "ubuntu".into();
        second.name = "Ubuntu".into();
        second.recipe = BootRecipe::Casper;
        second.url = "https://example.invalid/ubuntu.iso".into();
        second.volume_id = Some("UBUNTU".into());
        c.entries.push(second);
        c
    }

    fn app() -> Arc<App> {
        Arc::new(App::new(
            catalog(),
            std::env::temp_dir().join("oubliette-installer-api-test"),
        ))
    }

    fn base() -> PlanRequest {
        PlanRequest {
            device: String::new(),
            name: "test".into(),
            selections: vec![SelectionRef {
                source: SourceRef::Catalog("fedora".into()),
                encryption: Encryption::PerOs,
                persistence_bytes: 8 * 1024 * 1024 * 1024,
            }],
            shared_persistence_bytes: 0,
            include_duress: true,
            decoy_bytes: 2 * 1024 * 1024 * 1024,
            vault_slots: 8,
            device_bytes: 128 * 1024 * 1024 * 1024,
        }
    }

    #[test]
    fn a_plan_lists_every_container_that_needs_a_passphrase() {
        // The UI builds its passphrase form from this list. If a container were
        // missing, provisioning would reject the install at the last moment with
        // "missing passphrase", after the user had already confirmed the wipe.
        let summary = app().plan(&base()).unwrap();
        let names: Vec<&str> = summary.containers.iter().map(|c| c.name.as_str()).collect();
        assert!(names.contains(&"decoy"), "{names:?}");
        assert!(names.contains(&"duress"), "{names:?}");
        assert_eq!(summary.slots_used, summary.containers.len());
    }

    #[test]
    fn a_data_container_is_never_labeled_a_decoy() {
        // The recipe format lets only one container hold the Normal role, so the
        // planner marks later data containers Decoy to satisfy it. Showing one of
        // those as "decoy", beside the words "hand this passphrase over", would
        // invite someone to surrender the passphrase to their own files.
        // Both sides of the guard, directly, because the fixture below cannot reach
        // one of them. `base()` has a single selection, so the planner produces
        // fedora(Normal), decoy(Decoy, holding nothing) and duress(Duress) -- and the
        // only container with `holds_data` true carries Normal. So the loop only ever
        // exercised the `R::Normal` arm, and the `R::Decoy if !holds_data` guard that
        // is the entire reason `holds_data` is a parameter was never reached with it
        // true. Measured: replacing both `R::Decoy` arms with one unguarded arm
        // returning "decoy"/"Hand this passphrase over" left the whole workspace green.
        //
        // Asserted on `describe` rather than only through a richer fixture because
        // this does not depend on the planner continuing to order containers the way
        // it does today.
        use oubliette_manifest::RoleSpec;
        let (label, text) = describe(RoleSpec::Decoy, true);
        assert_eq!(
            label, "your data",
            "a Decoy-roled container that holds an operating system's data must not be \
             labeled a decoy"
        );
        assert!(
            !text.contains("Hand this"),
            "a container holding real data is described as bait: {text}"
        );
        let (label, text) = describe(RoleSpec::Decoy, false);
        assert_eq!(label, "decoy", "the real decoy must still be called one");
        assert!(
            text.contains("Hand this"),
            "the real decoy no longer says what it is for: {text}"
        );

        // And through the planner, with a fixture that actually produces a Decoy-roled
        // container holding real data. One per-OS selection plus one shared-encryption
        // selection is enough: `wants_shared` pushes "shared" after the per-OS ones
        // and `skip(1)` then marks it Decoy.
        let two = Arc::new(App::new(
            catalog_with_two(),
            std::env::temp_dir().join("oubliette-installer-api-test-two"),
        ));
        let summary = two.plan(&two_selections()).unwrap();
        assert!(
            summary.containers.iter().any(|c| summary
                .container_for
                .iter()
                .filter(|m| m.container.as_deref() == Some(c.name.as_str()))
                .count()
                > 0
                && c.name != "fedora"),
            "the fixture produced no second data-holding container, so the loop below \
             is back to exercising one role: {:?}",
            summary.containers
        );
        for c in &summary.containers {
            let holds_data = summary
                .container_for
                .iter()
                .any(|m| m.container.as_deref() == Some(c.name.as_str()));
            if holds_data {
                assert_ne!(
                    c.role, "decoy",
                    "{} holds an operating system's data and must not be called a decoy",
                    c.name
                );
                assert!(
                    !c.explanation.contains("Hand this"),
                    "{} holds real data but is described as bait: {}",
                    c.name,
                    c.explanation
                );
            }
        }
    }

    /// A plan with a second data-holding container, which `base()` does not produce.
    fn two_selections() -> PlanRequest {
        let mut req = base();
        req.selections.push(SelectionRef {
            source: SourceRef::Catalog("ubuntu".into()),
            encryption: Encryption::PerOs,
            persistence_bytes: 8 * 1024 * 1024 * 1024,
        });
        req
    }

    #[test]
    fn the_original_single_selection_fixture_still_plans() {
        let summary = app().plan(&base()).unwrap();
        for c in &summary.containers {
            let holds_data = summary
                .container_for
                .iter()
                .any(|m| m.container.as_deref() == Some(c.name.as_str()));
            if holds_data {
                assert_ne!(
                    c.role, "decoy",
                    "{} holds an operating system's data and must not be called a decoy",
                    c.name
                );
                assert!(
                    !c.explanation.contains("Hand this"),
                    "{} holds real data but is described as bait: {}",
                    c.name,
                    c.explanation
                );
            }
        }
    }

    #[test]
    fn the_real_decoy_is_still_labeled_a_decoy() {
        // The container created for the purpose, which no OS stores data in.
        let summary = app().plan(&base()).unwrap();
        let decoy = summary
            .containers
            .iter()
            .find(|c| c.name == "decoy")
            .expect("a decoy container");
        assert_eq!(decoy.role, "decoy");
        assert!(
            decoy.explanation.contains("Hand this"),
            "{}",
            decoy.explanation
        );
    }

    #[test]
    fn the_duress_container_is_labeled_with_what_it_destroys() {
        // A duress passphrase field that does not say it erases the stick is a trap.
        let summary = app().plan(&base()).unwrap();
        let duress = summary
            .containers
            .iter()
            .find(|c| c.role == "duress")
            .expect("a duress container");
        let text = duress.explanation.to_lowercase();
        assert!(text.contains("erase"), "{text}");
        assert!(text.contains("unrecoverable"), "{text}");
        /* And it must not promise more than the threat model allows. This field said
         * "The data becomes unrecoverable." flatly, which is the claim
         * docs/THREAT-MODEL.md lists among the ones this project does not make --
         * contradicted by Wei et al. and by cryptsetup's own downgrade of its wipe on
         * non-rotational media. The overwrite is best-effort on flash, so the sentence
         * has to say so. This test pinned the word and not the hedge, which is how the
         * two came to disagree. */
        assert!(
            text.contains("cannot be guaranteed"),
            "the duress field promises unconditional destruction: {text}"
        );
    }

    #[test]
    fn the_decoy_size_slider_names_only_the_container_that_has_a_size() {
        /* index.html labeled the slider "Size of each of the decoy and duress
         * containers". The planner makes no duress container: the duress entry names
         * the decoy as the volume it opens and gets zero bytes and no extent
         * (`ContainerSpec::opens`), which is what lets compliance under coercion look
         * like ordinary use. So the label promised a second container of this size, on
         * the step where the reader decides how much of the stick to give up, and the
         * review step then showed a duress line of 0 B under a slider that had said
         * otherwise.
         *
         * Two facts are held together here on purpose. The first is the planner's: the
         * duress entry has no size and the decoy has the requested one. The second is
         * the page's: the slider describes the decoy alone. If the first ever changes,
         * this fails on it and names the label as the thing to re-read. */
        let req = base();
        let summary = app().plan(&req).unwrap();
        let duress = summary
            .containers
            .iter()
            .find(|c| c.role == "duress")
            .expect("a duress entry");
        assert_eq!(
            duress.bytes, 0,
            "the duress entry has a size of its own now; the slider label in index.html \
             describes the decoy alone and would need to say so no longer"
        );
        let decoy = summary
            .containers
            .iter()
            .find(|c| c.name == "decoy")
            .expect("a decoy container");
        assert_eq!(decoy.bytes, req.decoy_bytes, "the slider sizes the decoy");

        let page = include_str!("../ui/index.html");
        let label = page
            .split_once(r#"<label for="decoy-bytes">"#)
            .and_then(|(_, rest)| rest.split_once("</label>"))
            .map(|(text, _)| text.split_whitespace().collect::<Vec<_>>().join(" "))
            .expect("index.html labels the decoy-bytes slider");
        assert!(
            label.to_lowercase().contains("decoy"),
            "the slider label no longer names the decoy: {label:?}"
        );
        assert!(
            !label.to_lowercase().contains("each") && !label.to_lowercase().contains("duress"),
            "the slider still claims to size a duress container too, which is never \
             made: {label:?}"
        );
    }

    #[test]
    fn a_device_too_small_is_reported_in_gib_not_as_a_generic_failure() {
        let mut req = base();
        req.device_bytes = 4 * 1024 * 1024 * 1024;
        let err = app().plan(&req).unwrap_err();
        assert!(err.contains("GiB"), "{err}");
    }

    #[test]
    fn an_unknown_catalog_id_names_the_id() {
        let mut req = base();
        req.selections[0].source = SourceRef::Catalog("nope".into());
        let err = app().plan(&req).unwrap_err();
        assert!(err.contains("nope"), "{err}");
    }

    #[test]
    fn a_local_image_that_was_never_probed_says_to_add_it_again() {
        // Rather than hashing a multi-gigabyte file inside a plan call that the UI
        // makes on every slider move.
        //
        // The file has to exist for this to be the case it says it is: an image that
        // cannot be read is reported with the reason it cannot be read, which is a
        // different answer to a different question.
        let dir = test_dir("never-probed");
        let path = dir.join("never-probed.iso");
        std::fs::write(&path, minimal_iso("NEVER", 0)).unwrap();

        let mut req = base();
        req.selections[0].source = SourceRef::Local(path.display().to_string());
        // A minimal ISO probes as an unknown family, which gets no persistence entry
        // and so may not be given a container; these tests are about the probe record.
        req.selections[0].encryption = Encryption::None;
        let err = app().plan(&req).unwrap_err();
        assert!(err.contains("never-probed.iso"), "{err}");
        assert!(err.contains("has not been examined"), "{err}");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn selecting_nothing_says_so() {
        let mut req = base();
        req.selections.clear();
        let err = app().plan(&req).unwrap_err();
        assert!(err.contains("no operating systems selected"), "{err}");
    }

    #[test]
    fn more_containers_than_slots_is_rejected_with_the_numbers() {
        let mut req = base();
        req.vault_slots = 2;
        let err = app().plan(&req).unwrap_err();
        assert!(err.contains("vault slots"), "{err}");
    }

    /// The smallest thing `oubliette_iso::probe` accepts, with a volume identifier of
    /// our choosing and `filler` bytes appended so two of them differ in length.
    ///
    /// Enough of an ISO9660 image to probe: a primary volume descriptor at sector 16
    /// carrying "CD001", a 2048-byte logical block size and an empty root directory
    /// extent. No El Torito and no family markers, so it probes as an unrecognized
    /// image, which is all these cases need -- what is being tested is which record
    /// comes back, not what is in it.
    fn minimal_iso(volume_id: &str, filler: usize) -> Vec<u8> {
        const SECTOR: usize = 2048;
        const PVD_SECTOR: usize = 16;
        let mut bytes = vec![0u8; SECTOR * 24 + filler];
        let pvd = &mut bytes[PVD_SECTOR * SECTOR..(PVD_SECTOR + 1) * SECTOR];
        pvd[0] = 1;
        pvd[1..6].copy_from_slice(b"CD001");
        pvd[6] = 1;
        let id = format!("{volume_id:<32}");
        pvd[40..72].copy_from_slice(&id.as_bytes()[..32]);
        pvd[80..84].copy_from_slice(&24u32.to_le_bytes());
        pvd[128..130].copy_from_slice(&2048u16.to_le_bytes());
        // Root directory record, embedded at offset 156: an extent of zero length, so
        // there are no entries to walk.
        pvd[156] = 34;
        bytes
    }

    /// A scratch directory of this test's own.
    fn test_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "oubliette-installer-api-{label}-{}",
            std::process::id()
        ));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_file_rewritten_since_it_was_probed_is_not_planned_from_the_old_record() {
        // The dangerous case, and the reason the lookup is keyed on the file rather
        // than on the path. Replacing an image under the same name is ordinary --- a
        // download that failed verification, a re-export --- and the page goes on
        // referring to it by path. Planning from the record left over from the previous
        // contents puts that image's SHA-256, volume identifier and initramfs family
        // into the recipe. Each one is load-bearing, so the stick does not boot, and
        // nothing on it says why.
        let dir = test_dir("rewritten");
        let path = dir.join("image.iso");
        std::fs::write(&path, minimal_iso("FIRST", 0)).unwrap();

        let app = app();
        let first = app.probe(&path).unwrap();
        assert_eq!(first.volume_id.as_deref(), Some("FIRST"));

        // Rewritten, with a different length so the stamp differs whatever the
        // filesystem's timestamp granularity turns out to be. Not re-probed: the point
        // is what happens when the page plans without probing again.
        std::fs::write(&path, minimal_iso("SECOND", 4096)).unwrap();

        let mut req = base();
        req.selections[0].source = SourceRef::Local(path.display().to_string());
        // A minimal ISO probes as an unknown family, which gets no persistence entry
        // and so may not be given a container; these tests are about the probe record.
        req.selections[0].encryption = Encryption::None;
        let err = app
            .plan(&req)
            .expect_err("planning from a record that no longer describes the file");
        assert!(err.contains("has changed since it was examined"), "{err}");

        // And probing again makes it work, with the new image's identifier.
        let second = app.probe(&path).unwrap();
        assert_eq!(second.volume_id.as_deref(), Some("SECOND"));
        app.plan(&req).expect("a re-probed image plans");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn probing_the_same_path_twice_leaves_one_record_for_it() {
        // Otherwise the cache grows by a dead record every time someone re-exports an
        // image, and every one of them is a record something could later pick the
        // wrong one of.
        let dir = test_dir("one-record");
        let path = dir.join("image.iso");
        let app = app();

        std::fs::write(&path, minimal_iso("FIRST", 0)).unwrap();
        app.probe(&path).unwrap();
        std::fs::write(&path, minimal_iso("SECOND", 4096)).unwrap();
        app.probe(&path).unwrap();

        let cache = app.probed.lock().unwrap();
        let for_path: Vec<&Probed> = cache
            .values()
            .filter(|p| p.path == path.display().to_string())
            .collect();
        assert_eq!(for_path.len(), 1, "{for_path:?}");
        assert_eq!(for_path[0].volume_id.as_deref(), Some("SECOND"));
        drop(cache);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_probed_image_that_has_not_changed_plans_without_being_probed_again() {
        // The positive control. A lookup that refused everything would pass both cases
        // above, and would stop the installer working at all.
        let dir = test_dir("unchanged");
        let path = dir.join("image.iso");
        std::fs::write(&path, minimal_iso("STEADY", 0)).unwrap();

        let app = app();
        app.probe(&path).unwrap();
        let mut req = base();
        req.selections[0].source = SourceRef::Local(path.display().to_string());
        // A minimal ISO probes as an unknown family, which gets no persistence entry
        // and so may not be given a container; these tests are about the probe record.
        req.selections[0].encryption = Encryption::None;
        app.plan(&req).expect("an unchanged probed image plans");
        // Twice, because the page re-plans on every slider move.
        app.plan(&req).expect("and goes on planning");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_probed_image_that_has_been_deleted_says_so_rather_than_planning() {
        let dir = test_dir("deleted");
        let path = dir.join("image.iso");
        std::fs::write(&path, minimal_iso("GONE", 0)).unwrap();

        let app = app();
        app.probe(&path).unwrap();
        std::fs::remove_file(&path).unwrap();

        let mut req = base();
        req.selections[0].source = SourceRef::Local(path.display().to_string());
        // A minimal ISO probes as an unknown family, which gets no persistence entry
        // and so may not be given a container; these tests are about the probe record.
        req.selections[0].encryption = Encryption::None;
        let err = app
            .plan(&req)
            .expect_err("a deleted image cannot be planned");
        assert!(err.contains("cannot be read"), "{err}");
        // The operating system's reason, not "add it again".
        assert!(!err.contains("add it again"), "{err}");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn probing_something_that_is_not_an_image_names_the_file() {
        let dir = std::env::temp_dir().join("oubliette-installer-probe-test");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("not-an-iso.bin");
        std::fs::write(&path, b"this is not an ISO").unwrap();
        let err = app().probe(&path).unwrap_err();
        assert!(err.contains("not-an-iso.bin"), "{err}");
    }

    #[test]
    fn probing_a_directory_is_refused() {
        let err = app().probe(Path::new("/tmp")).unwrap_err();
        assert!(err.contains("not a file"), "{err}");
    }

    #[test]
    fn the_ui_request_shape_deserializes_from_what_the_page_sends() {
        // Pinned because the page and this struct are edited in different files and
        // nothing else would catch a renamed field until someone clicked Install.
        let body = br#"{
            "device": "/dev/sdb",
            "name": "my stick",
            "selections": [
                {"source": {"catalog": "fedora"}, "encryption": "per-os",
                 "persistenceBytes": 8589934592},
                {"source": {"local": "/mnt/x.iso"}, "encryption": "none"}
            ],
            "sharedPersistenceBytes": 1073741824,
            "includeDuress": true,
            "decoyBytes": 2147483648,
            "vaultSlots": 8,
            "deviceBytes": 137438953472
        }"#;
        let req: PlanRequest = serde_json::from_slice(body).unwrap();
        assert_eq!(req.device, "/dev/sdb");
        assert_eq!(req.selections.len(), 2);
        assert!(matches!(
            req.selections[1].source,
            SourceRef::Local(ref p) if p == "/mnt/x.iso"
        ));
        assert_eq!(req.selections[1].encryption, Encryption::None);
        // Omitted persistenceBytes defaults rather than failing the whole parse.
        assert_eq!(req.selections[1].persistence_bytes, 0);
    }

    #[test]
    fn the_catalog_endpoint_returns_entries_under_the_key_the_page_reads() {
        // The catalog's TOML schema keys its list "os"; the page reads "entries".
        // Serializing oubliette_catalog::Catalog straight out would therefore give the
        // page an empty list and no error, which is exactly how it broke once.
        let app = app();
        let req = Request {
            method: "GET".into(),
            path: "/api/catalog".into(),
            ..Default::default()
        };
        let res = route(&app, &req);
        assert_eq!(res.status, 200);
        let crate::http::Body::Bytes(body) = res.body else {
            panic!("expected a fixed body")
        };
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let entries = json["entries"].as_array().expect("an entries array");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["id"], "fedora");
        assert_eq!(entries[0]["recipe"], "dracut");
        // The URL is of no use to the page and is not sent.
        assert!(entries[0].get("url").is_none(), "{:?}", entries[0]);
    }

    #[test]
    fn the_shipped_tails_is_listed_without_persistence() {
        /* /api/catalog's supportsPersistence is what the page defaults a selection's
         * encryption from, and it came from the family alone: Tails, live-boot, was
         * offered a container by default, which its own `nopersistence` never uses.
         * Read from the catalog the installer ships, so the entry under test is the
         * one people get. */
        let app = Arc::new(App::new(
            oubliette_catalog::Catalog::from_toml(crate::BUILTIN_CATALOG)
                .expect("the built-in catalog parses"),
            std::env::temp_dir().join("oubliette-installer-api-tails"),
        ));
        let req = Request {
            method: "GET".into(),
            path: "/api/catalog".into(),
            ..Default::default()
        };
        let res = route(&app, &req);
        let crate::http::Body::Bytes(body) = res.body else {
            panic!("expected a fixed body")
        };
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let entries = json["entries"].as_array().expect("an entries array");
        let tails: Vec<&serde_json::Value> = entries
            .iter()
            .filter(|e| e["id"].as_str().is_some_and(|id| id.starts_with("tails")))
            .collect();
        assert!(
            !tails.is_empty(),
            "the shipped catalog has no Tails to check"
        );
        for t in &tails {
            assert_eq!(t["supportsPersistence"], false, "{t}");
        }
        // And the rest of live-boot still has it: the word decides, not the family.
        assert!(
            entries
                .iter()
                .any(|e| e["recipe"] == "live-boot" && e["supportsPersistence"] == true),
            "no live-boot entry offers persistence any more"
        );
    }

    #[test]
    fn the_disk_list_the_page_gets_carries_no_serial_numbers() {
        /* The server keeps each disk's serial, to tell two sticks of one model apart
         * before the wipe; the page shows size and model and has no use for it. */
        let mut stick = crate::disks::Disk {
            path: "/dev/oubliette-test-sdz".into(),
            name: "oubliette-test-sdz".into(),
            bytes: 32 * 1024 * 1024 * 1024,
            model: "ACME Stick".into(),
            removable: true,
            rotational: false,
            blocked: None,
            caution: None,
            serials: Vec::new(),
        };
        stick.serials = vec!["4C530001010101101234".into()];
        let app = Arc::new(
            App::new(
                catalog(),
                std::env::temp_dir().join("oubliette-api-serials"),
            )
            .with_disks(vec![stick]),
        );
        let req = Request {
            method: "GET".into(),
            path: "/api/disks".into(),
            ..Default::default()
        };
        let res = route(&app, &req);
        assert_eq!(res.status, 200);
        let crate::http::Body::Bytes(body) = res.body else {
            panic!("expected a fixed body")
        };
        let text = String::from_utf8(body).unwrap();
        assert!(text.contains("ACME Stick"), "{text}");
        assert!(!text.contains("4C530001010101101234"), "{text}");
    }

    #[test]
    fn an_unknown_endpoint_is_a_404_not_a_panic() {
        let app = app();
        let req = Request {
            method: "GET".into(),
            path: "/api/nonsense".into(),
            ..Default::default()
        };
        assert_eq!(route(&app, &req).status, 404);
    }

    #[test]
    fn a_malformed_body_is_a_400_with_a_readable_message() {
        let app = app();
        let req = Request {
            method: "POST".into(),
            path: "/api/plan".into(),
            body: b"{not json".to_vec().into(),
            ..Default::default()
        };
        assert_eq!(route(&app, &req).status, 400);
    }
}
