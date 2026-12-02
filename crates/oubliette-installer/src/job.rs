//! Running an install: downloads, provisioning, then copying the images on.
//!
//! One install per run of the installer, in a thread of its own, reporting through
//! [`crate::progress`]. There is no cancel. That is deliberate rather than lazy:
//! between writing the GPT and finishing the vault there is no state a user could be
//! returned to, so a "cancel" button would offer a safety it cannot deliver. The point
//! of no return is the confirmation, and it is the confirmation that is made explicit.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use oubliette_sys::{Live, Sys};
use zeroize::Zeroizing;

use crate::api::App;
use crate::progress::Progress;

/// What the UI posts to start an install.
/// What the page posts to start an install.
///
/// Not `Clone`: the passphrases in here are scrubbed on the way out, and a copy
/// somewhere else would be a copy nothing scrubs.
#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JobRequest {
    /// The plan to carry out.
    #[serde(flatten)]
    pub plan: crate::api::PlanRequest,
    /// One passphrase per container, keyed by container name.
    ///
    /// Cleared by [`start`] as soon as the `ContainerSecret` list is built, which is
    /// the only thing that should outlive this request. They were
    /// left as ordinary heap `String`s and carried into the install thread for the
    /// length of the whole install, then freed unscrubbed -- in a root process that
    /// keeps running after the install, since the kiosk session lasts until the
    /// machine is shut down. For a duress passphrase, whose entire value is that
    /// nobody else knows it, freed heap in a long-lived root process is the wrong
    /// place to leave it.
    pub passphrases: std::collections::HashMap<String, Zeroizing<String>>,
    /// Must repeat `plan.device` exactly.
    ///
    /// A second, redundant statement of which disk to destroy. The UI fills it from
    /// what the user typed into the confirmation box, so a request that reaches this
    /// endpoint without a human having read the device path cannot succeed.
    pub confirm_device: String,
    /// Whether the caller means to overwrite the installer's own stick.
    ///
    /// The medium is a legitimate target once a `toram` boot has copied it into RAM and
    /// unmounted it, which is what makes one stick enough. It still destroys the
    /// installer, so the request has to say so: the server could work out for itself
    /// that the disk is free, but not that the page ever told the user what it costs.
    #[serde(default)]
    pub overwrite_installer: bool,
}

/// Where an install has got to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Phase {
    /// Nothing started.
    Idle,
    /// Fetching and verifying images.
    Downloading,
    /// Partitioning, encrypting and installing the boot chain.
    Provisioning,
    /// Copying images onto the payload partition.
    Copying,
    /// Finished successfully.
    Done,
    /// Stopped with an error.
    Failed,
}

/// The install, and where it has got to.
pub struct Job {
    /// Events for the UI to follow.
    pub progress: Arc<Progress>,
    phase: Mutex<Phase>,
    /// What went wrong, when `phase` is `Failed`.
    error: Mutex<Option<String>>,
    started: AtomicBool,
    /// Whether the target disk has been written to.
    ///
    /// `run` marks one line as the point after which nothing can be thrown away, and
    /// this is set when it crosses it. Two things need the answer and neither could
    /// work it out: whether "Start again" names something the server will accept, and
    /// whether the page may tell the operator the disk was not touched.
    wrote: AtomicBool,
    /// When the current run began, for the `at_ms` stamp on every progress event.
    ///
    /// The page's time-left estimate is bytes moved over time elapsed, and the time
    /// used to be the browser's: `performance.now()` at the moment the page saw each
    /// event. The log is replayed in full to every new reader, so after a reconnect or
    /// a reload the whole run's progress arrived in one burst and the rate was an
    /// hour's worth of bytes over a few seconds -- "under a minute left" for a fill
    /// with most of an hour to go. A stamp taken here, from a monotonic clock started
    /// with the run, travels with the event and reads the same however many times the
    /// event is replayed.
    started_at: Mutex<std::time::Instant>,
}

/// A snapshot of the job, for `/api/state`.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JobState {
    /// Where it has got to.
    pub phase: Phase,
    /// The failure message, if it failed.
    pub error: Option<String>,
    /// Whether the target disk has been written to.
    ///
    /// The same answer the `error` event carries, for the page that was not there to
    /// receive it. A page reloaded onto a failed install reads this snapshot and
    /// nothing else, and without the flag it could only say "the install stopped":
    /// not whether the disk was touched, and not that the server had re-armed itself
    /// (`release_if_untouched`) so that starting again would work. The operator was
    /// left on a dead panel with a stick the server was ready to write.
    pub wrote: bool,
    /// Every event so far, so a reloaded page can redraw the log.
    pub events: Vec<serde_json::Value>,
}

impl Job {
    /// A job that has not started.
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            progress: Progress::new(),
            phase: Mutex::new(Phase::Idle),
            error: Mutex::new(None),
            started: AtomicBool::new(false),
            wrote: AtomicBool::new(false),
            started_at: Mutex::new(std::time::Instant::now()),
        })
    }

    /// Current state.
    pub fn state(&self) -> JobState {
        JobState {
            phase: self.phase.lock().map(|p| *p).unwrap_or(Phase::Failed),
            error: self.error.lock().ok().and_then(|e| e.clone()),
            wrote: self.has_written(),
            events: self
                .progress
                .snapshot()
                .iter()
                .filter_map(|e| serde_json::from_str(e).ok())
                .collect(),
        }
    }

    /// Clear what the previous run left behind, because this is a new one.
    ///
    /// `release_if_untouched` re-arms the install latch after a failure that wrote
    /// nothing, deliberately, so an operator who fixes the cause can try again. Nothing
    /// reset the rest of the run state, and the retry was therefore invisible:
    /// `Progress::finish` had set a flag that `Progress::push` checks before appending,
    /// so every event the second run emitted was dropped, and `error` still held the
    /// first run's message. So the retry really ran -- partitioning and encrypting a
    /// disk, as root -- while `/api/state` reported a live phase beside the previous
    /// failure and the progress stream replayed that failure's `"wrote": false`. The
    /// operator was told the install had failed and touched nothing, while it was in
    /// fact under way.
    ///
    /// Called when the latch is taken rather than when it is released: after a refusal
    /// the operator still has to be able to read why, so the old error is stale only
    /// once a new run actually begins.
    fn begin_run(&self) {
        self.progress.restart();
        if let Ok(mut e) = self.error.lock() {
            *e = None;
        }
        if let Ok(mut started_at) = self.started_at.lock() {
            *started_at = std::time::Instant::now();
        }
        self.set_phase(Phase::Idle);
    }

    /// Milliseconds since the current run began: the clock progress events carry.
    ///
    /// Saturating rather than wrapping on the conversion, which `as_millis` makes a
    /// `u128` -- a run would have to last half a billion years to reach it, but a
    /// stamp that wrapped to a small number would make the page's rate negative.
    fn elapsed_ms(&self) -> u64 {
        let elapsed = self
            .started_at
            .lock()
            .map(|started_at| started_at.elapsed())
            .unwrap_or_default();
        u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
    }

    fn set_phase(&self, phase: Phase) {
        if let Ok(mut p) = self.phase.lock() {
            *p = phase;
        }
        self.emit(serde_json::json!({ "t": "phase", "phase": phase }));
    }

    /// Report one line from the provisioner.
    ///
    /// Machine-readable lines become progress events rather than log lines. The
    /// random fill takes most of an hour on a large stick, and a log that scrolls
    /// percentages is not the same as something that looks like it is working.
    ///
    /// `at_ms` is this job's clock, not the wall clock and not the browser's: see
    /// [`Job::started_at`]. The page computes its rate from the difference between two
    /// of these, so the estimate does not depend on when the page happened to see the
    /// events.
    fn say(&self, text: impl Into<String>) {
        let text = text.into();
        match oubliette_cli::provision::parse_progress(&text) {
            Some((what, done, total)) => self.emit(serde_json::json!({
                "t": "progress",
                "what": what,
                "done": done,
                "total": total,
                "at_ms": self.elapsed_ms(),
            })),
            None => self.emit(serde_json::json!({ "t": "log", "text": text })),
        }
    }

    /// Record that the disk is being written to from here on.
    fn wrote_to_disk(&self) {
        self.wrote.store(true, Ordering::SeqCst);
    }

    /// Whether anything may have reached the disk.
    pub fn has_written(&self) -> bool {
        self.wrote.load(Ordering::SeqCst)
    }

    /// Give up the one-install latch, but only if the disk was never touched.
    ///
    /// One install per process is deliberate for a run that got as far as writing. For
    /// a run refused before that, it was a dead end: five of the refusals in [`run`]
    /// end by telling the operator nothing was written and to start again, and the
    /// latch stayed set, so the next `POST /api/install` answered "an install is
    /// already running" with nothing running and nothing written. On the kiosk image
    /// that costs a reboot, five steps re-walked and every passphrase retyped -- which
    /// is the same condition the failed-spawn reset further down exists to avoid.
    fn release_if_untouched(&self) {
        if !self.has_written() {
            self.started.store(false, Ordering::SeqCst);
        }
    }

    fn fail(&self, why: String) {
        if let Ok(mut p) = self.phase.lock() {
            *p = Phase::Failed;
        }
        if let Ok(mut e) = self.error.lock() {
            *e = Some(why.clone());
        }
        // `wrote` travels with the error because the page cannot work it out from the
        // text and used to assert the wrong answer: every failure, including the five
        // refusals that happen before anything is written, was shown under "The disk is
        // likely to be partly provisioned" -- directly contradicting the message
        // printed beside it, about the one fact these messages exist to convey.
        self.emit(serde_json::json!({
            "t": "error",
            "text": why,
            "wrote": self.has_written(),
        }));
        self.progress.finish();
    }

    fn emit(&self, value: serde_json::Value) {
        // An event that cannot be serialized would be a bug in this file rather than
        // anything the user did, and losing the whole log to it would be worse than
        // losing the one line.
        if let Ok(text) = serde_json::to_string(&value) {
            self.progress.push(text);
        }
    }
}

/// Refuse an install whose downloads will not fit where they are staged.
///
/// Nothing compared the planned total against the staging filesystem, although
/// `planned_downloads` carries the exact figure. On the live image the scratch
/// directory is RAM-backed, so a 6 GB image on a 4 GB machine died with ENOSPC
/// reported only as `could not download <name>` -- no hint that memory was the limit.
/// The more insidious case is two images that just fit: the downloads succeed,
/// provisioning starts, and the machine runs the long random fill under severe memory
/// pressure, where an OOM kill leaves a half-provisioned disk.
///
/// The margin covers filesystem metadata and the slack between a catalog's recorded
/// size and the file that arrives. A dry run reports an unbounded amount of space, so
/// this never refuses one.
fn check_scratch_space(
    sys: &mut Sys<Live>,
    scratch: &Path,
    downloads: &[oubliette_catalog::Download],
) -> Result<(), String> {
    const MARGIN: u64 = 64 * 1024 * 1024;

    let needed = downloads
        .iter()
        .try_fold(0u64, |total, d| total.checked_add(d.bytes))
        .and_then(|total| total.checked_add(MARGIN))
        .ok_or_else(|| {
            "the selected images add up to more bytes than can be counted".to_string()
        })?;

    let free = sys.free_bytes(scratch).map_err(|e| {
        format!(
            "could not check the free space on {}: {e}",
            scratch.display()
        )
    })?;
    let reclaimable = reclaimable_bytes(scratch, downloads);
    if free.saturating_add(reclaimable) >= needed {
        return Ok(());
    }
    Err(format!(
        "the images need {} of staging space but {} has {} free. Nothing was \
         written to the disk.\n           Downloads are staged in that directory, which on the live image is held in \
         memory; --scratch points it somewhere with more room.",
        human(needed),
        scratch.display(),
        human(free),
    ))
}

/// Bytes already held by the exact files this run is about to overwrite.
///
/// Credited to the free space, because they are not a cost this install has to pay
/// twice: `Sys::fetch` runs `curl --output <dest>`, which truncates the destination as
/// it begins writing it, so each of these files is released immediately before its
/// replacement is downloaded.
///
/// This exists because of the retry path. A run refused above the point of no return --
/// the disk vanishing, the guard rejecting it, a passphrase collision -- leaves every
/// image it already staged on disk, and `release_if_untouched` invites the operator to
/// try again. Without this, that retry was refused for want of space it was already
/// holding: a 6 GiB image downloaded, the install refused on the next check, and the
/// second attempt told there was not enough room to download the file sitting in the
/// directory it just named.
///
/// Only the files named by *this* plan are counted. Something staged by an earlier run
/// and no longer selected is not going to be truncated by this one, so its bytes stay a
/// real cost.
fn reclaimable_bytes(scratch: &Path, downloads: &[oubliette_catalog::Download]) -> u64 {
    downloads
        .iter()
        .filter_map(|d| std::fs::metadata(scratch.join(&d.name)).ok())
        .filter(std::fs::Metadata::is_file)
        .map(|m| m.len())
        .fold(0u64, |total, len| total.saturating_add(len))
}

/// Fetch one image, leaving nothing behind if the transfer fails.
///
/// curl keeps whatever it managed to write, so a transfer cut off part way left a
/// fraction of an image under the name a whole one would have -- in a directory that
/// is RAM-backed on the live image and that nothing ever cleans, and which the user is
/// then offered by name if they go looking for a local image to add. The
/// digest-mismatch branch in the caller already deletes for exactly this reason: "a
/// half-trusted image with a correct name is exactly the thing that gets used later by
/// mistake". The path that produces such a file follows the same policy.
fn fetch_image(sys: &mut Sys<Live>, url: &str, dest: &Path, name: &str) -> Result<(), String> {
    match sys.fetch(url, dest) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = std::fs::remove_file(dest);
            Err(format!(
                "could not download {name}: {e}. The partial file was discarded."
            ))
        }
    }
}

/// What a caught panic says, for the one message a reader will see.
///
/// `panic!` with a literal yields a `&str` payload and `panic!` with a format yields a
/// `String`; anything else is a payload this cannot read, and saying so is better than
/// an empty message.
fn panic_message(panic: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = panic.downcast_ref::<&str>() {
        return (*s).to_string();
    }
    if let Some(s) = panic.downcast_ref::<String>() {
        return s.clone();
    }
    "an unknown failure".to_string()
}

/// Refuse a target that is gone, in use, or no longer the disk that was confirmed.
///
/// `confirmed` is the disk as it looked when the install was accepted; passing it makes
/// this an identity check as well as a liveness one.
///
/// Called twice: once before an install is accepted, and again immediately before the
/// wipe. The second call is the one that matters. The first runs before the downloads,
/// which for several images is the longest part of an install, and in that window a
/// stick can be unplugged, an automounter can mount the target, an array can be
/// assembled on it, or a different disk can be plugged in and take the kernel name the
/// one that left has given up. A check that decides whether a disk may be erased
/// belongs next to the erasure.
fn check_target(
    app: &App,
    device: &str,
    confirmed: Option<&crate::disks::Disk>,
    acknowledged: bool,
) -> Result<crate::disks::Disk, String> {
    let disks = app.disks_now();
    let target = disks
        .iter()
        .find(|d| d.path == device)
        .ok_or_else(|| format!("{device} is not attached any more"))?;
    if let Some(why) = &target.blocked {
        return Err(format!("{device} cannot be used: {why}"));
    }
    // The one disk that may be written and must not be written by accident: the
    // installer's own, after a `toram` boot released it. Enforced here rather than left
    // to the page, because the server can see that the disk is free but not that
    // anybody was ever shown what writing it costs. A client that omits the
    // acknowledgement gets the cost as its error, which is the same text the page
    // shows beside the row.
    if let Some(cost) = &target.caution {
        if !acknowledged {
            return Err(format!("{device}: {cost}"));
        }
    }
    if let Some(was) = confirmed {
        same_disk(was, target)?;
    }
    Ok(target.clone())
}

/// Whether the disk now at a path is still the one that was confirmed.
///
/// A kernel name is not an identity: unplug `/dev/sdb` and plug something else in, and
/// the newcomer can be handed the name the one that left gave up. Size, model and --
/// where sysfs has one -- the device's own serial are what can be read without opening
/// it, and a disagreement in any of them means this is the confirmed disk in name only.
/// Size and model alone passed a stick's twin from the same multipack; the serial tells
/// them apart, and where either disk has none the other two still decide.
fn same_disk(was: &crate::disks::Disk, now: &crate::disks::Disk) -> Result<(), String> {
    let serial_differs = !was.serials.is_empty()
        && !now.serials.is_empty()
        && !was.serials.iter().any(|s| now.serials.contains(s));
    if was.bytes == now.bytes && was.model == now.model && !serial_differs {
        return Ok(());
    }
    if serial_differs {
        return Err(format!(
            "{} is not the disk that was confirmed any more: it is another {} of {}, \
             whose serial number is not the confirmed one's. Nothing was written. Start \
             again.",
            now.path,
            now.model,
            human(now.bytes),
        ));
    }
    Err(format!(
        "{} is not the disk that was confirmed any more: it was {} of {}, and is now \
         {} of {}. Nothing was written. Start again.",
        now.path,
        human(was.bytes),
        was.model,
        human(now.bytes),
        now.model,
    ))
}

/// Whether the disk now at the chosen path is the size the page showed for it.
///
/// What a person confirms is what the page was showing: a path, and beside it the size
/// and model from the last disk list it read. The page reads that list only while the
/// disk step is on screen, and the passphrases and the review come after it, so the
/// size it sends with the install can be minutes old -- and in those minutes the disk
/// it describes can have been unplugged and its kernel name handed to whatever was
/// plugged in next. `start` used to replace the page's figure with the size of the
/// disk now at the path, which planned the install against the newcomer, and then
/// handed the newcomer to `run` as the confirmed disk, so the identity check before
/// the wipe compared it with itself. A different size is a different disk.
///
/// Zero means no size was sent -- the field exists for planning without a disk, and
/// the image's self-test posts its install without one -- so there is nothing to
/// compare, and the disk's own size is used as before.
fn as_shown(shown_bytes: u64, now: &crate::disks::Disk) -> Result<(), String> {
    if shown_bytes == 0 || shown_bytes == now.bytes {
        return Ok(());
    }
    Err(format!(
        "{} is not the disk that was chosen any more: the page showed {} there, and it \
         is now {} of {}. Nothing was written. Start again.",
        now.path,
        human(shown_bytes),
        human(now.bytes),
        now.model,
    ))
}

/// What [`admit`] lets through to an install: the request, its passphrases as the
/// secrets provisioning takes, and the disk the request was checked against.
struct Admitted {
    req: JobRequest,
    secrets: Vec<oubliette_cli::provision::ContainerSecret>,
    target: crate::disks::Disk,
}

/// Start an install, if one is not already running.
pub fn start(app: &Arc<App>, req: JobRequest) -> Result<(), String> {
    let Admitted {
        req,
        secrets,
        target,
    } = admit(app, req)?;

    if app
        .job
        .started
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("an install is already running".to_string());
    }
    spawn(app, req, secrets, target)
}

/// Everything that decides whether an install may start, and nothing that starts it.
///
/// Apart from [`start`] so that it can be tested: the checks here decide whether a
/// disk may be erased, and a test that reached the thread `start` spawns would need a
/// disk to write. The disk-swap guard rests on the `as_shown` call below, and nothing
/// tested it there -- only `as_shown` itself, as a free function, so a change that
/// stopped calling it passed every test.
fn admit(app: &App, mut req: JobRequest) -> Result<Admitted, String> {
    // Every passphrase has to be one the boot prompt can deliver, and the rule for that
    // is `oubliette_cli::passphrase::check`, shared with `provision`: not empty, no
    // control character. The passphrases here come from a web page as strings rather
    // than through that module's readers, so this is where the rule meets them. It is
    // applied before anything else, since it needs no plan to see.
    //
    // The first form of this check was the installer's own and refused only a line
    // break. That one had formatted a container nothing could open: luksFormat took
    // the whole of stdin as a key file, newline included, while `open` was then reading
    // stdin as a passphrase and stopping at the first newline, so "pa\nss" from the
    // page sealed a container that no entry at the prompt -- which reads one line --
    // and not even the installer's own open could unlock, and provisioning found that
    // out after the wipe and the fill. Both cryptsetup calls read to end of file now,
    // but the prompt still reads one line, and the same reasoning covers a carriage
    // return or a tab: the prompt cannot deliver it, so the container must not be
    // sealed with it. Nor a character outside ASCII, which the prompt can deliver only
    // under a keymap that has the key, and the initramfs it runs in usually has the
    // kernel's US map. One rule in one place, so the installer and the command-line
    // tool cannot drift apart again; the page states the rule beside the fields and
    // applies the same one, so this is normally reached only by a client that is not
    // the page.
    for (name, p) in &req.passphrases {
        if let Err(why) = oubliette_cli::passphrase::check(p.as_bytes()) {
            return Err(format!("the passphrase for the {name} container {why}"));
        }
    }
    if req.confirm_device != req.plan.device || req.plan.device.is_empty() {
        return Err("the confirmation did not match the disk to be erased".to_string());
    }

    // The disk must still be present, and must still be one we are willing to write.
    // Re-checked here rather than trusted from the earlier /api/disks call, because
    // minutes of choosing passphrases may have passed and the user may have unplugged
    // something. Checked again in `run`, immediately before the wipe.
    let target = check_target(app, &req.plan.device, None, req.overwrite_installer)?;
    as_shown(req.plan.device_bytes, &target)?;

    // The size the partition table is laid out against comes from the real disk, not
    // from the request. `PlanRequest::device_bytes` is used as-is when it is non-zero,
    // which for a preview is harmless, but for an install it means the layout is
    // computed against whatever the client claimed the disk was -- a page holding a
    // stale figure, or a crafted body. The answer is on hand: the disk this install
    // was just allowed to write, and `as_shown` above has made sure it is the one the
    // page showed.
    req.plan.device_bytes = target.bytes;

    // Plan again, for the same reason, and because the containers it produces are what
    // the passphrases must cover.
    let summary = app.plan(&req.plan)?;

    let mut secrets = Vec::new();
    for container in &summary.containers {
        // Present, and already held to the rule above, emptiness included.
        let p = req.passphrases.get(&container.name).ok_or_else(|| {
            format!(
                "no passphrase was given for the {} container",
                container.name
            )
        })?;
        secrets.push(oubliette_cli::provision::ContainerSecret {
            name: container.name.clone(),
            passphrase: Zeroizing::new(p.as_bytes().to_vec()),
        });
    }

    // Dropped here, which scrubs each one, rather than carried into the install thread
    // and held for the length of the install. `secrets` is the copy that is meant to
    // outlive this function, and it zeroizes on drop of its own accord.
    req.passphrases.clear();

    // Two containers sharing a passphrase is never intended and is dangerous; see
    // `provision::shared_passphrase`, which `provision::run` also refuses with. Asked
    // here as well so the refusal comes before the downloads rather than after them.
    if let Some((first, second)) = oubliette_cli::provision::shared_passphrase(&secrets) {
        return Err(format!(
            "the {first} and {second} containers were given the same passphrase. They \
             must differ, or one will silently open the other's volume."
        ));
    }

    Ok(Admitted {
        req,
        secrets,
        target,
    })
}

/// Run an admitted install on its own thread. The caller holds the latch.
fn spawn(
    app: &Arc<App>,
    req: JobRequest,
    secrets: Vec<oubliette_cli::provision::ContainerSecret>,
    target: crate::disks::Disk,
) -> Result<(), String> {
    // The latch is ours, so any error, phase and progress still on the job belong to a
    // run that has ended. See `Job::begin_run`.
    app.job.begin_run();

    let app = Arc::clone(app);
    let job = Arc::clone(&app.job);
    // Kept out of the closure so the latch can still be reached if the spawn fails.
    let latch = Arc::clone(&app.job);
    let spawned = std::thread::Builder::new()
        .name("oubliette-install".into())
        .spawn(move || {
            // One install per process is deliberate, so the latch above is never
            // cleared on a run that actually started. But a run has to *end* for that
            // to be honest, and the two arms below were the only places the phase, the
            // error and the progress log were ever settled. An unwind inside `run`
            // reached neither: the job stayed in `Provisioning` with no error
            // recorded, `Progress` was never finished, and every `Follow` reader --
            // the page's own progress stream among them -- stayed parked on the
            // condition variable for the life of the process. `Phase::Failed` is the
            // one honest signal available, so a panic is routed into it.
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                run(&app, &req, secrets, &target)
            }));
            match outcome {
                Ok(Ok(())) => {
                    job.set_phase(Phase::Done);
                    job.progress.finish();
                }
                Ok(Err(why)) => {
                    job.fail(why);
                    job.release_if_untouched();
                }
                Err(panic) => {
                    let untouched = !job.has_written();
                    let what = panic_message(&*panic);
                    // The old message claimed a part-written disk for every panic,
                    // which is wrong for one raised above the boundary -- and that
                    // claim is the reason the operator cannot retry.
                    job.fail(if untouched {
                        format!(
                            "the install stopped unexpectedly: {what}. Nothing was \
                             written to the disk."
                        )
                    } else {
                        format!(
                            "the install stopped unexpectedly: {what}. The disk is \
                             likely to be partly provisioned."
                        )
                    });
                    job.release_if_untouched();
                }
            }
        });
    // Set back when the thread never started, so a failed spawn does not leave the
    // installer refusing every later attempt with "an install is already running"
    // while nothing is running at all -- which in the kiosk image is unrecoverable,
    // there being no terminal and no exit for `Restart=on-failure` to act on.
    if let Err(e) = spawned {
        latch.started.store(false, Ordering::SeqCst);
        return Err(format!("could not start the install: {e}"));
    }
    Ok(())
}

/// Carry out an install. Runs on its own thread; every error becomes a message.
fn run(
    app: &Arc<App>,
    req: &JobRequest,
    secrets: Vec<oubliette_cli::provision::ContainerSecret>,
    confirmed: &crate::disks::Disk,
) -> Result<(), String> {
    let job = &app.job;
    let device = PathBuf::from(&req.plan.device);
    let summary = app.plan(&req.plan)?;

    // --- images -----------------------------------------------------------------
    job.set_phase(Phase::Downloading);
    std::fs::create_dir_all(&app.scratch)
        .map_err(|e| format!("could not use {}: {e}", app.scratch.display()))?;

    let mut sys = Sys::new(Live);

    // Where each selection's image ended up, in selection order.
    let mut staged: Vec<PathBuf> = Vec::new();
    let planned_downloads = app.downloads_for(&req.plan)?;
    check_scratch_space(&mut sys, &app.scratch, &planned_downloads).map_err(|e| {
        job.say(format!("error: {e}"));
        e
    })?;
    let mut downloads = planned_downloads.iter();

    for selection in &req.plan.selections {
        match &selection.source {
            crate::api::SourceRef::Local(path) => staged.push(PathBuf::from(path)),
            crate::api::SourceRef::Catalog(_) => {
                let d = downloads
                    .next()
                    .ok_or("the plan and the selection list disagree about downloads")?;
                let dest = app.scratch.join(&d.name);
                job.say(format!("downloading {} ({})", d.name, human(d.bytes)));
                fetch_image(&mut sys, &d.url, &dest, &d.name)?;

                job.say(format!("verifying {}", d.name));
                let digest = oubliette_iso::sha256_file(&dest)
                    .map_err(|e| format!("could not hash {}: {e}", d.name))?;
                // Through `Download::verify` rather than `digest != d.sha256`, which
                // is what this was. The crate that publishes the expected digest owns
                // the comparison, so there is one definition of what matching means
                // and one message for not matching; a second comparison written here
                // is a second opinion on hex case and whitespace in the place where
                // being wrong means installing an image nobody vouched for.
                if let Err(mismatch) = d.verify(&digest) {
                    // Deleted rather than left on disk: a half-trusted image with a
                    // correct name is exactly the thing that gets used later by
                    // mistake.
                    let _ = std::fs::remove_file(&dest);
                    return Err(format!("{mismatch} The download was discarded."));
                }
                staged.push(dest);
            }
        }
    }

    // --- what the images actually are --------------------------------------------
    //
    // Every image is now a file on disk, so the boot-relevant metadata is read from
    // the file rather than taken from the catalog: the ISO9660 volume identifier,
    // which `root=live:CDLABEL=` must match exactly, and whether the image ships its
    // own `loopback.cfg`. Both change between point releases, and a catalog that
    // recorded them would be one more thing to get stale -- with the symptom being a
    // stick that provisions perfectly and then fails to boot.
    job.say("examining the images");
    let mut local_selections = req.plan.clone();
    for (selection, path) in local_selections.selections.iter_mut().zip(&staged) {
        // Read before the source is rewritten below: the catalog entry is the only
        // place the image's own extra kernel parameters exist, and they cannot be
        // recovered from the file the way the rest of this metadata is.
        let extra_cmdline = match &selection.source {
            crate::api::SourceRef::Catalog(id) => {
                app.catalog.get(id).and_then(|e| e.extra_cmdline.clone())
            }
            crate::api::SourceRef::Local(_) => None,
        };
        let probed = app.probe_with(path, extra_cmdline)?;
        job.say(format!(
            "{}: {:?} family, volume id {}, {} its own loopback.cfg",
            probed.name,
            probed.recipe,
            probed.volume_id.as_deref().unwrap_or("none"),
            if probed.has_loopback_cfg {
                "ships"
            } else {
                "does not ship"
            },
        ));
        selection.source = crate::api::SourceRef::Local(probed.path);
    }

    // --- the stick --------------------------------------------------------------
    job.set_phase(Phase::Provisioning);
    let mut recipe = app.recipe_for(&local_selections)?;

    // The passphrases were matched against the containers of the earlier plan.
    // Re-planning from probed images must not have changed them; if it somehow did,
    // stop now, while the disk is still untouched, rather than provision containers
    // whose passphrases belong to different roles.
    let planned: Vec<&str> = recipe.containers.iter().map(|c| c.name.as_str()).collect();
    let expected: Vec<&str> = summary.containers.iter().map(|c| c.name.as_str()).collect();
    if planned != expected {
        return Err(format!(
            "the plan changed after examining the images ({expected:?} became \
             {planned:?}), so the passphrases can no longer be matched to the right \
             containers. Nothing was written. Start again."
        ));
    }

    // The unlock helper, resolved here rather than left to the boot-chain step.
    //
    // It is needed at the very end of provisioning, long after the disk has been
    // repartitioned, and without it the boot chain refuses to write persistence
    // entries at all. Finding out then would mean a wiped disk and no stick to show
    // for it, so it is resolved while nothing has been written -- the one thing a
    // person cannot undo is the wipe.
    let unlock_helper = oubliette_cli::boot::find_unlock_helper().ok_or_else(|| {
        format!(
            concat!(
                "the oubliette-unlock helper is missing from this installer image, and ",
                "encrypted persistence cannot boot without it. It is expected at {}. ",
                "Nothing was written to the disk."
            ),
            oubliette_cli::boot::HELPER_SEARCH
                .first()
                .copied()
                .unwrap_or("/usr/lib/oubliette/oubliette-unlock")
        )
    })?;
    job.say(format!("unlock helper: {}", unlock_helper.display()));

    // How exFAT will be mounted, resolved here for the same reason and with the same
    // consequence if it is left until it is needed.
    //
    // The copy phase named the kernel driver directly -- `mount -t exfat` -- which on
    // a host whose kernel was built without CONFIG_EXFAT_FS cannot reach exfat-fuse,
    // because that package installs `/sbin/mount.exfat-fuse` and no `/sbin/mount.exfat`.
    // Such a host ran the whole install -- the partition table, the containers, the
    // hour-long random fill, the sealed vault, the boot chain -- and then failed on the
    // last step with no images copied and no manifest written. Nothing in the
    // pre-flight covered it: `REQUIRED_TOOLS` looks for the `mkfs.exfat` binary, which
    // is not the same thing as a driver that can mount what it makes.
    let exfat = oubliette_cli::payload::exfat_mount_method().ok_or_else(|| {
        format!(
            "{}\n  Nothing was written to the disk.",
            oubliette_cli::payload::PayloadError::NoExfatSupport
        )
    })?;
    job.say(format!("exFAT will be mounted with -t {}", exfat.fstype()));

    if recipe.vault_salt.is_none() {
        // Minted here rather than left to provisioning so it is recorded in the log
        // before anything destructive happens. It is public, but it is also required
        // to unlock: without it the vault cannot be probed at all.
        let salt = hex::encode(oubliette_vault::generate_vault_salt());
        job.say(format!("vault salt for this stick: {salt}"));
        recipe.vault_salt = Some(salt);
    }

    let scratch = oubliette_cli::scratch::Scratch::namespaced(&recipe.name)
        .map_err(|e| format!("could not make a scratch directory: {e}"))?;
    if !scratch.ram_backed() {
        job.say(format!(
            "note: no RAM-backed filesystem available, so transient LUKS2 headers are \
             written to {} and only best-effort scrubbed",
            scratch.dir().display()
        ));
    }

    // The disk checked one last time, just before `provision::run`, which has a
    // pre-flight of its own -- the disk in use, the device claim, the size, the tools,
    // GRUB's modules -- and says when it is about to write through `on_first_write`.
    // That is where this job starts counting as having written. It was marked here,
    // before the call, and every refusal from that pre-flight then reached the page as
    // a partly provisioned disk, against the "Nothing was written." in its own text,
    // with the latch left set and nothing written.
    check_target(
        app,
        &req.plan.device,
        Some(confirmed),
        req.overwrite_installer,
    )?;

    let provisioned = {
        let progress = Arc::clone(job);
        let mut say = move |s: &str| progress.say(s);
        let writing = Arc::clone(job);
        let mut first_write = move || writing.wrote_to_disk();
        let mut opts = oubliette_cli::provision::Options {
            overwrite_installer: req.overwrite_installer,
            device: device.clone(),
            secrets,
            keyslot_cost: oubliette_cli::provision::KeyslotCost::default(),
            scratch: &scratch,
            progress: &mut say,
            fill_persistence: true,
            unlock_helper: Some(unlock_helper),
            on_first_write: Some(&mut first_write),
        };
        oubliette_cli::provision::run(&mut sys, &recipe, &mut opts)
            .map_err(|e| format!("provisioning failed: {e}"))?
    };

    let images: Vec<(PathBuf, String)> = staged
        .iter()
        .map(|p| {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "image.iso".to_string());
            (p.clone(), name)
        })
        .collect();

    // --- the images onto the payload --------------------------------------------
    job.set_phase(Phase::Copying);
    let payload = oubliette_cli::provision::partition_path(&device, payload_partition(&recipe));
    let mount = app.scratch.join("payload");
    std::fs::create_dir_all(&mount)
        .map_err(|e| format!("could not make {}: {e}", mount.display()))?;
    // `provisioned` is alive here, and that is load-bearing: it holds the device
    // claim, and the moment the claim goes, udevd re-reads the partition table and the
    // partition nodes vanish for an instant. This mount lost that race -- "mount
    // /dev/vda2 ... failed: mount exited with status 32", with every byte of the stick
    // already written -- when the claim was dropped at the end of `provision::run`.
    // See `Provisioned::claim`; it is released below, after the unmount.
    sys.mount(&payload, &mount, exfat.fstype())
        .map_err(|e| format!("could not mount the payload partition: {e}"))?;

    let outcome = copy_images(job, &mount, &images, &provisioned.public_manifest);

    // Unmount whatever happened above, so a failed copy still leaves a flushed,
    // consistent filesystem rather than a half-written one held open.
    if let Err(e) = sys.unmount(&mount) {
        job.say(format!("warning: could not unmount the payload: {e}"));
    }
    // Only now does the device claim go, with nothing of ours on the disk open, so the
    // re-read udevd answers it with finds nothing busy and the kernel's view of the
    // table is the one just written.
    drop(provisioned);
    outcome?;

    job.say("done. Remove the stick and boot a machine from it.");
    Ok(())
}

/// Copy the images and the public manifest onto the mounted payload filesystem.
fn copy_images(
    job: &Arc<Job>,
    mount: &Path,
    images: &[(PathBuf, String)],
    public_manifest: &str,
) -> Result<(), String> {
    // The shared constant, not a third spelling of "isos". The boot menu is generated
    // against `provision::DEFAULT_ISO_DIR`, so a directory named again here is a stick
    // that provisions cleanly and asks the kernel for images that are somewhere else.
    let iso_dir = mount.join(oubliette_cli::payload::ISO_DIR);
    std::fs::create_dir_all(&iso_dir)
        .map_err(|e| format!("could not make {}: {e}", iso_dir.display()))?;

    for (source, name) in images {
        job.say(format!("copying {name} onto the stick"));
        std::fs::copy(source, iso_dir.join(name))
            .map_err(|e| format!("could not copy {name}: {e}"))?;
    }

    std::fs::write(
        mount.join(oubliette_manifest::PUBLIC_MANIFEST_NAME),
        public_manifest,
    )
    .map_err(|e| {
        format!(
            "could not write {}: {e}",
            oubliette_manifest::PUBLIC_MANIFEST_NAME
        )
    })?;

    // The list the boot menu's own verification entry reads. The menu this installer
    // writes offers "Check the N image(s) on this stick"; without this file that entry
    // has nothing to check against and says so -- on every stick the GUI ever made,
    // at the one moment a reader wanted an answer. `copy-images` writes it on the
    // command-line path; this is the same list, from the same generator, so the two
    // paths produce the same stick.
    //
    // Parsed back from the bytes just written rather than from a struct, so what is
    // hashed into the list is what the stick actually carries: if the manifest on the
    // payload cannot be read, `status` and the menu would fail later, and failing here
    // names the reason while the mount is still open.
    let public = oubliette_manifest::PublicManifest::from_toml(public_manifest).map_err(|e| {
        format!(
            "could not read back the {} just written: {e}",
            oubliette_manifest::PUBLIC_MANIFEST_NAME
        )
    })?;
    let sums = iso_dir.join(oubliette_boot::SHA256SUMS_NAME);
    std::fs::write(&sums, oubliette_boot::sha256sums(&public))
        .map_err(|e| format!("could not write {}: {e}", sums.display()))?;
    job.say(format!(
        "wrote {} for the boot menu's verification entry",
        oubliette_boot::SHA256SUMS_NAME
    ));
    Ok(())
}

/// Which partition number holds the payload.
fn payload_partition(recipe: &oubliette_manifest::Recipe) -> u32 {
    oubliette_layout::plan(&recipe.layout_request())
        .ok()
        .and_then(|l| {
            l.partitions
                .iter()
                .find(|p| p.name.to_lowercase().contains("payload"))
                .map(|p| p.number)
        })
        .unwrap_or(2)
}

/// Bytes as something a person reads.
fn human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i + 1 < UNITS.len() {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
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

    #[test]
    fn a_failure_before_the_disk_is_touched_gives_the_latch_back() {
        /* One install per process is deliberate, and for a run that got as far as
         * writing it is right. For a run refused above the point of no return it was a
         * dead end: five of those refusals end by saying nothing was written and to
         * start again, and the next POST got "an install is already running" with
         * nothing running. On the kiosk image, with no terminal and nothing for
         * Restart=on-failure to act on, that is a reboot and every passphrase retyped.
         */
        let job = Job::new();
        job.started.store(true, Ordering::SeqCst);
        assert!(!job.has_written());
        job.release_if_untouched();
        assert!(
            !job.started.load(Ordering::SeqCst),
            "a refusal that wrote nothing must leave the installer able to start again"
        );

        // And the other side: once the disk is being written, the latch stays.
        let job = Job::new();
        job.started.store(true, Ordering::SeqCst);
        job.wrote_to_disk();
        job.release_if_untouched();
        assert!(
            job.started.load(Ordering::SeqCst),
            "a run that reached the disk must not be restartable in the same process"
        );
    }

    #[test]
    fn a_staged_image_is_credited_to_the_space_a_retry_needs() {
        /* The space half of the retry path. A run refused above the point of no return
         * leaves its downloads staged, and `release_if_untouched` invites another
         * attempt -- which used to be refused for want of room it was already holding,
         * because the planned total was compared against free space with nothing
         * credited for the files the download is about to truncate. */
        let dir = std::env::temp_dir().join("oubliette-reclaimable");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let want = |name: &str, bytes: u64| oubliette_catalog::Download {
            url: format!("https://example.invalid/{name}"),
            name: name.to_string(),
            bytes,
            sha256: "0".repeat(64),
        };
        let downloads = vec![want("a.iso", 4096), want("b.iso", 4096)];

        assert_eq!(
            reclaimable_bytes(&dir, &downloads),
            0,
            "nothing staged yet, so nothing to credit"
        );

        // What the refused run left behind.
        std::fs::write(dir.join("a.iso"), vec![0u8; 4096]).unwrap();
        assert_eq!(
            reclaimable_bytes(&dir, &downloads),
            4096,
            "the staged image will be truncated by its own re-download"
        );

        // Something an earlier, different plan staged. This run will not touch it, so
        // its bytes are a real cost and must not be credited.
        std::fs::write(dir.join("stale.iso"), vec![0u8; 100_000]).unwrap();
        assert_eq!(
            reclaimable_bytes(&dir, &downloads),
            4096,
            "only the files this plan names are going to be overwritten"
        );

        // A directory sitting where an image would go is not reclaimable space either.
        std::fs::create_dir(dir.join("b.iso")).unwrap();
        assert_eq!(
            reclaimable_bytes(&dir, &downloads),
            4096,
            "a directory is not a file this download will truncate"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_retry_after_a_refusal_is_a_run_the_page_can_actually_see() {
        /* The other half of `release_if_untouched`. Re-arming the latch let a second
         * install start; nothing reset the rest of the run, so the second one was
         * invisible. `Progress::push` appends only while the log is unfinished and
         * `fail` finishes it, so every event of the retry was dropped, and `error` still
         * held the first failure -- a live phase reported next to the previous run's
         * "nothing was written", for the whole of an install that was writing. */
        let job = Job::new();

        job.started.store(true, Ordering::SeqCst);
        job.fail("refused before anything was written".to_string());
        job.release_if_untouched();
        assert!(job.progress.finished(), "a failed run ends its log");
        assert!(
            job.state().error.is_some(),
            "and the operator can still read why"
        );

        // The second POST wins the latch, which is where the reset belongs.
        assert!(
            job.started
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok(),
            "the latch must be free after a refusal that wrote nothing"
        );
        job.begin_run();

        assert!(
            !job.progress.finished(),
            "the retry's log must accept events; while finished, push drops every one"
        );
        assert!(
            job.state().error.is_none(),
            "the previous run's error must not be reported during this one"
        );
        assert_eq!(job.state().phase, Phase::Idle, "the retry starts from Idle");

        job.set_phase(Phase::Downloading);
        job.emit(serde_json::json!({"t": "step", "text": "second run"}));
        let seen = job.progress.snapshot();
        assert!(
            seen.iter().any(|e| e.contains("second run")),
            "the retry's own events must reach the log: {seen:?}"
        );
        assert!(
            !seen.iter().any(|e| e.contains("refused before anything")),
            "and the previous run's must not still be in it: {seen:?}"
        );
    }

    #[test]
    fn the_error_event_says_whether_the_disk_was_touched() {
        /* The page cannot work this out from the message text, and it used to assert
         * the answer: every failure, the five pre-wipe refusals included, was shown
         * under "The disk is likely to be partly provisioned" -- contradicting the
         * sentence printed directly above it. */
        let job = Job::new();
        job.fail("refused before anything was written".to_string());
        let said = job
            .progress
            .snapshot()
            .iter()
            .filter_map(|e| serde_json::from_str::<serde_json::Value>(e).ok())
            .find(|e| e["t"] == "error")
            .expect("the failure is in the log");
        assert_eq!(said["wrote"], serde_json::json!(false), "{said}");

        let job = Job::new();
        job.wrote_to_disk();
        job.fail("the random fill failed".to_string());
        let said = job
            .progress
            .snapshot()
            .iter()
            .filter_map(|e| serde_json::from_str::<serde_json::Value>(e).ok())
            .find(|e| e["t"] == "error")
            .expect("the failure is in the log");
        assert_eq!(said["wrote"], serde_json::json!(true), "{said}");
    }

    #[test]
    fn the_state_says_whether_the_disk_was_touched() {
        /* The error event says it, and the live page reads it there; a reloaded page
         * never sees that event. It reads /api/state, which carried the phase, the
         * message and the log, and not this -- so a page reloaded onto a refusal that
         * wrote nothing could not offer to start again, although the server had already
         * given the latch back for exactly that case. */
        let job = Job::new();
        job.fail("refused before anything was written".to_string());
        let state = job.state();
        assert_eq!(state.phase, Phase::Failed);
        assert!(
            !state.wrote,
            "/api/state claims the disk was written by a run refused before the wipe"
        );
        let json = serde_json::to_value(&state).expect("the state serializes");
        assert_eq!(
            json["wrote"],
            serde_json::json!(false),
            "the flag must reach the page under the name app.js reads: {json}"
        );

        let job = Job::new();
        job.wrote_to_disk();
        job.fail("the random fill failed".to_string());
        let state = job.state();
        assert!(
            state.wrote,
            "/api/state says the disk was untouched after the point of no return"
        );
        assert_eq!(
            serde_json::to_value(&state).expect("the state serializes")["wrote"],
            serde_json::json!(true)
        );
    }

    #[test]
    fn both_ways_a_run_can_end_badly_consult_the_latch_rule() {
        /* `release_if_untouched` is only worth anything if the arms that end a run call
         * it, and nothing else here can tell: a test would need a real device and a
         * real thread to reach them. So the source is read, with the test module cut
         * off first -- without that, the calls in the test above satisfy the search. */
        let me = include_str!("job.rs");
        let code = me
            .split_once("#[cfg(test)]")
            .map(|(before, _)| before)
            .expect("there is a test module below the code");
        let arms = code
            .split_once("match outcome {")
            .map(|(_, rest)| rest)
            .expect("the thread matches on the outcome")
            .split_once("\n        });")
            .map(|(a, _)| a)
            .expect("the spawn closure ends");
        let refused = arms
            .split_once("Ok(Err(")
            .map(|(_, rest)| rest)
            .expect("there is a refusal arm");
        let (refused, panicked) = refused
            .split_once("Err(panic)")
            .expect("there is a panic arm");
        assert!(
            refused.contains("release_if_untouched"),
            "a refusal inside the install thread no longer gives the latch back"
        );
        assert!(
            panicked.contains("release_if_untouched"),
            "a panic inside the install thread no longer gives the latch back"
        );

        /* And the flag both arms read is set where the disk is first written: inside
         * `provision::run`, through `on_first_write`, immediately before it erases the
         * partition table. This test used to pin it just before the call, which is
         * where it was -- and that made every refusal from provisioning's own
         * pre-flight a "partly provisioned" disk with the latch left set. Nothing else
         * can check where it is set, since a test that reached the real `run` would
         * need a disk to write; what `on_first_write` itself promises, before every
         * command that touches the device and never from a refused run, is tested in
         * provision.rs. */
        let body = code
            .split_once("fn run(")
            .map(|(_, rest)| rest)
            .expect("run is in this file");
        let marks: Vec<&str> = body
            .lines()
            .map(str::trim)
            .filter(|l| l.contains("wrote_to_disk()") && !l.starts_with("//"))
            .collect();
        assert_eq!(
            marks,
            ["let mut first_write = move || writing.wrote_to_disk();"],
            "the job must count as having written from provisioning's first write, and \
             from nowhere else"
        );
        assert!(
            body.contains("on_first_write: Some(&mut first_write)"),
            "the closure that marks the job is not the one provisioning is given"
        );

        /* And `run` asks the last question before provisioning: `check_target`, with
         * the disk `admit` let through as the confirmed one, its answer propagated.
         * What `check_target` does with that disk is tested on a fixture; that `run`
         * asks at all can only be read here. */
        // Read without whitespace, and without the comma rustfmt puts after the last
        // argument when it breaks a call over lines, so the layout cannot decide it.
        let compact: String = body
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .replace(",)", ")");
        let recheck = compact
            .find("check_target(app,&req.plan.device,Some(confirmed),req.overwrite_installer)?;")
            .expect("run checks the disk against the confirmed one, and stops on a refusal");
        let provisioning = compact
            .find("oubliette_cli::provision::run(")
            .expect("run provisions");
        assert!(
            recheck < provisioning,
            "run checks the disk after provisioning it, not before"
        );
    }

    #[test]
    fn human_sizes_read_the_way_a_person_expects() {
        assert_eq!(human(512), "512 B");
        assert_eq!(human(1024), "1.0 KiB");
        assert_eq!(human(8 * 1024 * 1024 * 1024), "8.0 GiB");
    }

    #[test]
    fn a_fresh_job_is_idle_with_no_error() {
        let job = Job::new();
        let state = job.state();
        assert_eq!(state.phase, Phase::Idle);
        assert!(state.error.is_none());
        assert!(state.events.is_empty());
    }

    #[test]
    fn a_failure_is_recorded_as_the_phase_the_message_and_an_event() {
        let job = Job::new();
        job.fail("the disk went away".into());
        let state = job.state();
        assert_eq!(state.phase, Phase::Failed);
        assert_eq!(state.error.as_deref(), Some("the disk went away"));
        assert_eq!(state.events.len(), 1);
        assert_eq!(state.events[0]["t"], "error");
    }

    #[test]
    fn provisioner_progress_lines_become_progress_events() {
        let job = Job::new();
        job.say(format!(
            "{}random-fill 512 2048",
            oubliette_cli::provision::PROGRESS_PREFIX
        ));
        let state = job.state();
        assert_eq!(state.events.len(), 1);
        assert_eq!(state.events[0]["t"], "progress");
        assert_eq!(state.events[0]["what"], "random-fill");
        assert_eq!(state.events[0]["done"], 512);
        assert_eq!(state.events[0]["total"], 2048);
    }

    #[test]
    fn progress_events_carry_the_jobs_own_clock() {
        /* The page's time-left estimate is bytes moved over time elapsed. The time was
         * the browser's -- `performance.now()` when the page saw each event -- and the
         * log is replayed whole to every new reader, so after a reconnect or a reload
         * the run's progress arrived in a burst and an hour of bytes was divided by a
         * few seconds. The stamp has to be the server's, taken when the provisioner
         * reported the figure, so a replayed event says what it said the first time. */
        let job = Job::new();
        let line = |done: u64| {
            format!(
                "{}random-fill {done} 4096",
                oubliette_cli::provision::PROGRESS_PREFIX
            )
        };
        job.say(line(512));
        std::thread::sleep(std::time::Duration::from_millis(60));
        job.say(line(1024));

        let stamps: Vec<u64> = job
            .state()
            .events
            .iter()
            .map(|e| {
                e["at_ms"]
                    .as_u64()
                    .unwrap_or_else(|| panic!("a progress event carries no at_ms: {e}"))
            })
            .collect();
        assert_eq!(stamps.len(), 2);
        // Monotonic, and measuring the real gap: not a wall clock that can be set back,
        // and not a constant.
        assert!(
            stamps[1] >= stamps[0] + 50,
            "at_ms did not advance across a 60 ms gap: {stamps:?}"
        );

        // Relative to the run, not the process: a retry starts the clock again, so its
        // first sample is not an hour into the previous run's timeline.
        std::thread::sleep(std::time::Duration::from_millis(60));
        job.begin_run();
        job.say(line(16));
        let first_of_retry = job.state().events.last().map(|e| e["at_ms"].as_u64());
        let Some(Some(first_of_retry)) = first_of_retry else {
            panic!("the retry's progress event is missing or unstamped");
        };
        assert!(
            first_of_retry < stamps[1],
            "the retry's clock did not restart: its first sample is at {first_of_retry} ms, \
             after the previous run's last at {} ms",
            stamps[1]
        );
    }

    #[test]
    fn an_ordinary_provisioner_line_stays_a_log_line() {
        let job = Job::new();
        job.say("writing a fresh GPT");
        let state = job.state();
        assert_eq!(state.events[0]["t"], "log");
        assert_eq!(state.events[0]["text"], "writing a fresh GPT");
    }

    #[test]
    fn events_survive_for_a_page_that_reloads_mid_install() {
        let job = Job::new();
        job.set_phase(Phase::Downloading);
        job.say("downloading fedora.iso");
        let state = job.state();
        assert_eq!(state.phase, Phase::Downloading);
        assert_eq!(state.events.len(), 2);
        assert_eq!(state.events[1]["text"], "downloading fedora.iso");
    }

    /// A passphrase the boot prompt could never deliver -- a line break, a carriage
    /// return, a tab, a letter the US keymap has no key for, nothing at all -- is
    /// refused before anything is looked at, here
    /// with a device that does not exist, which is the next refusal. The rule is the
    /// command-line tool's (`oubliette_cli::passphrase::check`), so what is pinned here
    /// is that the installer goes through it, names the container, and says which byte
    /// class in the same words `provision` would use.
    #[test]
    fn a_passphrase_the_boot_prompt_could_not_deliver_is_refused_before_anything_else() {
        let app = Arc::new(crate::api::App::new(
            oubliette_catalog::Catalog::from_toml(crate::BUILTIN_CATALOG)
                .expect("the built-in catalog parses"),
            std::env::temp_dir().join("oubliette-linebreak-test"),
        ));
        let request = |passphrase: &str| {
            let mut passphrases = std::collections::HashMap::new();
            passphrases.insert("work".to_string(), Zeroizing::new(passphrase.to_string()));
            JobRequest {
                plan: crate::api::PlanRequest {
                    device: "/dev/sdb".into(),
                    name: "test".into(),
                    selections: Vec::new(),
                    shared_persistence_bytes: 0,
                    include_duress: false,
                    decoy_bytes: 0,
                    vault_slots: 8,
                    device_bytes: 64 * 1024 * 1024 * 1024,
                },
                passphrases,
                confirm_device: "/dev/sdb".into(),
                overwrite_installer: false,
            }
        };
        for (passphrase, names) in [
            ("pa\nss", "line break"),
            ("pa\rss", "carriage return"),
            ("secret\r", "carriage return"),
            ("pa\tss", "a tab"),
            ("pa\u{1}ss", "control character (byte 0x01)"),
            ("caf\u{e9}", "outside ASCII"),
            ("", "is empty"),
        ] {
            let why = start(&app, request(passphrase))
                .expect_err(&format!("{passphrase:?} in a passphrase must be refused"));
            assert!(
                why.contains(names),
                "{passphrase:?} should be refused naming {names:?}, got: {why}"
            );
            assert!(
                why.starts_with("the passphrase for the work container "),
                "it should name the container: {why}"
            );
            assert!(
                !why.contains("not attached"),
                "{passphrase:?} reached the disk check before the rule: {why}"
            );
        }
        // The one the page can actually produce -- a password field cannot hold a line
        // break -- carries the reason a person can act on.
        let why = start(&app, request("caf\u{e9}")).expect_err("refused");
        assert!(why.contains("US layout"), "{why}");
        assert!(
            !why.contains("caf"),
            "the refusal should not echo the passphrase: {why}"
        );
    }

    #[test]
    fn the_install_request_shape_deserializes_from_what_the_page_sends() {
        let body = br#"{
            "device": "/dev/sdb",
            "name": "s",
            "selections": [{"source": {"catalog": "fedora"}, "encryption": "shared"}],
            "sharedPersistenceBytes": 1073741824,
            "includeDuress": false,
            "vaultSlots": 8,
            "deviceBytes": 68719476736,
            "passphrases": {"shared": "hunter2"},
            "confirmDevice": "/dev/sdb"
        }"#;
        let req: JobRequest = serde_json::from_slice(body).unwrap();
        assert_eq!(req.plan.device, "/dev/sdb");
        assert_eq!(req.confirm_device, "/dev/sdb");
        assert_eq!(
            req.passphrases.get("shared").map(|p| p.as_str()),
            Some("hunter2")
        );
    }

    #[test]
    fn an_install_whose_confirmation_does_not_match_is_refused_before_anything_else() {
        /* The retype on the review screen is the last thing between a mistyped device
         * and a formatted disk, and the page can only disable a button. What makes it
         * mean anything is that the server checks it independently -- a client that
         * synthesized `confirmDevice` from the device it was already sending would
         * make the whole confirmation decorative, and nothing here noticed.
         *
         * Reached without a disk, a catalog hit or device-mapper, because this is the
         * first check in `start` after the passphrases' byte rule: everything
         * expensive is behind it.
         */
        let app = Arc::new(crate::api::App::new(
            oubliette_catalog::Catalog::from_toml(crate::BUILTIN_CATALOG)
                .expect("the built-in catalog parses"),
            std::env::temp_dir().join("oubliette-confirm-test"),
        ));
        let request = |device: &str, confirmed: &str| JobRequest {
            plan: crate::api::PlanRequest {
                device: device.into(),
                name: "test".into(),
                selections: Vec::new(),
                shared_persistence_bytes: 0,
                include_duress: false,
                decoy_bytes: 0,
                vault_slots: 8,
                device_bytes: 64 * 1024 * 1024 * 1024,
            },
            passphrases: std::collections::HashMap::new(),
            confirm_device: confirmed.into(),
            overwrite_installer: false,
        };

        for (device, confirmed, what) in [
            ("/dev/sdb", "/dev/sda", "a different disk"),
            ("/dev/sdb", "/dev/sdb1", "a partition of it"),
            ("/dev/sdb", "dev/sdb", "a path missing its leading slash"),
            ("/dev/sdb", "", "nothing typed at all"),
            ("/dev/sdb", " /dev/sdb", "an untrimmed copy"),
            ("", "", "no device, which must not confirm itself"),
        ] {
            let why = start(&app, request(device, confirmed))
                .expect_err(&format!("{what} must not confirm {device}"));
            assert!(
                why.contains("confirmation did not match") || why.contains("device"),
                "{what}: refused with {why:?}, which does not name the confirmation"
            );
        }

        // And the one that should get past this check. It fails later, for want of a
        // disk at that path, which is the next check rather than this one.
        let why = start(&app, request("/dev/sdb", "/dev/sdb"))
            .expect_err("there is no /dev/sdb on a test machine");
        assert!(
            !why.contains("confirmation did not match"),
            "a matching confirmation was refused as a mismatch: {why}"
        );
    }

    fn disk(path: &str, bytes: u64, model: &str) -> crate::disks::Disk {
        crate::disks::Disk {
            path: path.into(),
            name: path.trim_start_matches("/dev/").into(),
            bytes,
            model: model.into(),
            removable: true,
            rotational: false,
            blocked: None,
            caution: None,
            serials: Vec::new(),
        }
    }

    /// The method the install resolves on this machine, which is what the copy phase
    /// will pass to `mount -t`. Not an assertion about any particular answer -- it
    /// depends on the host -- only that one is reached and named.
    #[test]
    fn the_resolved_method_names_a_mount_helper_that_exists() {
        let Some(m) = oubliette_cli::payload::exfat_mount_method() else {
            return;
        };
        let fstype = m.fstype();
        assert!(fstype == "exfat" || fstype == "exfat-fuse", "{fstype}");
        if fstype == "exfat-fuse" {
            assert!(
                ["/sbin/mount.exfat-fuse", "/usr/sbin/mount.exfat-fuse"]
                    .iter()
                    .any(|p| std::path::Path::new(p).exists()),
                "exfat-fuse was chosen but its mount helper is not installed"
            );
        }
        println!("this host mounts exFAT with -t {fstype}");
    }

    fn download(name: &str, bytes: u64) -> oubliette_catalog::Download {
        oubliette_catalog::Download {
            url: format!("https://example.invalid/{name}"),
            name: name.to_string(),
            bytes,
            sha256: "0".repeat(64),
        }
    }

    #[test]
    fn an_install_whose_images_will_not_fit_the_scratch_is_refused_before_it_starts() {
        // Nothing compared the planned total against the staging filesystem, so on
        // the live image -- where that directory is RAM-backed -- the first download
        // died with ENOSPC reported as nothing more than "could not download".
        let mut sys = Sys::new(Live);
        let free = sys.free_bytes(&std::env::temp_dir()).expect("df");
        let too_much = vec![download("huge.iso", free.saturating_add(1))];

        let Err(why) = check_scratch_space(&mut sys, &std::env::temp_dir(), &too_much) else {
            panic!("{} free should not have fit {free}+1 bytes", free);
        };
        assert!(why.contains("staging space"), "{why}");
        assert!(why.contains("Nothing was written to the disk."), "{why}");
        assert!(
            why.contains(&std::env::temp_dir().display().to_string()),
            "{why}"
        );
    }

    #[test]
    fn an_install_that_fits_is_not_refused() {
        // The other side: a real figure from a real filesystem must pass, or this
        // check would simply block every install.
        let mut sys = Sys::new(Live);
        let tiny = vec![download("small.iso", 1024)];
        assert_eq!(
            check_scratch_space(&mut sys, &std::env::temp_dir(), &tiny),
            Ok(())
        );
        // And an install with nothing to download needs no space at all.
        assert_eq!(
            check_scratch_space(&mut sys, &std::env::temp_dir(), &[]),
            Ok(())
        );
    }

    #[test]
    fn image_sizes_that_do_not_add_up_are_refused_rather_than_wrapped() {
        let mut sys = Sys::new(Live);
        let absurd = vec![download("a.iso", u64::MAX), download("b.iso", u64::MAX)];
        let Err(why) = check_scratch_space(&mut sys, &std::env::temp_dir(), &absurd) else {
            panic!("that total should not have been accepted");
        };
        assert!(why.contains("more bytes than can be counted"), "{why}");
    }

    #[test]
    fn a_download_that_dies_part_way_leaves_nothing_behind() {
        // curl writes as it goes and keeps what it wrote, so a transfer cut off part
        // way -- a short body, a reset, ENOSPC -- used to leave a fraction of an image
        // under the name a whole one would have, in a directory that is RAM-backed on
        // the live image and that nothing ever cleans.
        //
        // The leftover is staged rather than produced by a real cut-off transfer:
        // `Sys::fetch` pins curl to `--proto =https`, so a plain HTTP test server is
        // refused before a connection is made and no file is written at all. What
        // matters, and what is asserted, is that a failed fetch leaves nothing at the
        // destination whatever curl did there.
        let dir = std::env::temp_dir().join("oubliette-partial-download");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("fedora.iso");
        std::fs::write(&dest, vec![b'x'; 500]).unwrap();
        let mut sys = Sys::new(Live);

        // Refused by curl's own protocol restriction, which is a fetch failure like
        // any other and reaches the same arm.
        let Err(why) = fetch_image(&mut sys, "http://127.0.0.1:1/a.iso", &dest, "fedora.iso")
        else {
            panic!("that fetch should not have succeeded");
        };
        assert!(why.starts_with("could not download fedora.iso:"), "{why}");
        assert!(why.contains("The partial file was discarded."), "{why}");
        assert!(
            !dest.exists(),
            "{} was left behind, {:?} bytes of it",
            dest.display(),
            std::fs::metadata(&dest).map(|m| m.len()),
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_panic_becomes_a_message_whatever_it_carried() {
        // Routing a panic into `Phase::Failed` is only worth doing if the reader is
        // told something, so every payload shape has to produce a line.
        let caught = |f: fn()| match std::panic::catch_unwind(f) {
            Ok(()) => panic!("that was supposed to panic"),
            Err(p) => panic_message(&*p),
        };
        let hushed = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let literal = caught(|| panic!("a literal"));
        let formatted = caught(|| panic!("{} {}", "a", "format"));
        let other = caught(|| std::panic::panic_any(7u8));
        std::panic::set_hook(hushed);
        assert_eq!(literal, "a literal");
        assert_eq!(formatted, "a format");
        assert_eq!(other, "an unknown failure");
    }

    #[test]
    fn an_install_is_refused_for_a_disk_of_another_size_than_the_page_showed() {
        /* The page reads the disk list only on its first step and sends the size it
         * showed with the install. A stick unplugged during the passphrases frees its
         * name for the next one plugged in, and `start` used to overwrite the page's
         * figure with the newcomer's size and plan against it -- and the identity
         * check before the wipe then compared the newcomer with itself.
         *
         * Mutation: `as_shown` returning Ok(()) for every size fails the first
         * assertion; requiring a size fails the one for a request that sent none. */
        let now = disk("/dev/sdb", 64 * 1024 * 1024 * 1024, "OTHER Backup Drive");
        let Err(why) = as_shown(32 * 1024 * 1024 * 1024, &now) else {
            panic!("a 64 GiB disk passed for the 32 GiB stick the page showed");
        };
        assert_eq!(
            why,
            "/dev/sdb is not the disk that was chosen any more: the page showed 32.0 GiB \
             there, and it is now 64.0 GiB of OTHER Backup Drive. Nothing was written. \
             Start again."
        );
        assert_eq!(
            as_shown(now.bytes, &now),
            Ok(()),
            "the disk the page showed"
        );
        assert_eq!(
            as_shown(0, &now),
            Ok(()),
            "a request that sent no size -- the image's self-test sends none -- has \
             nothing to compare"
        );
    }

    #[test]
    fn the_same_disk_is_accepted() {
        let d = disk("/dev/sdb", 32 * 1024 * 1024 * 1024, "ACME Stick");
        assert_eq!(same_disk(&d, &d.clone()), Ok(()));
    }

    #[test]
    fn a_twin_of_the_confirmed_stick_is_refused_by_its_serial() {
        /* Two sticks from one multipack: same size, same model, and the second plugged
         * in under the name the first gave up. Size and model passed it as the one
         * confirmed. Where both have a serial, the serial decides; where either has
         * none, size and model still do, as before. */
        let mut was = disk("/dev/sdb", 32 * 1024 * 1024 * 1024, "ACME Stick");
        was.serials = vec!["4C530001010101101234".into()];
        let mut twin = was.clone();
        twin.serials = vec!["4C530001010101105678".into()];
        let Err(why) = same_disk(&was, &twin) else {
            panic!("a stick's twin passed for it");
        };
        assert!(
            why.contains("serial") && why.contains("Nothing was written"),
            "{why}"
        );
        assert_eq!(same_disk(&was, &was.clone()), Ok(()));
        let mut silent = was.clone();
        silent.serials = Vec::new();
        assert_eq!(
            same_disk(&was, &silent),
            Ok(()),
            "no serial to compare is not a refusal"
        );
    }

    #[test]
    fn a_different_disk_at_the_same_path_is_refused() {
        // The window this closes: the confirmation and the wipe are separated by every
        // download an install needs, and a stick unplugged in that window frees its
        // kernel name for whatever is plugged in next.
        let was = disk("/dev/sdb", 32 * 1024 * 1024 * 1024, "ACME Stick");
        for now in [
            disk("/dev/sdb", 2 * 1024 * 1024 * 1024 * 1024, "ACME Stick"),
            disk("/dev/sdb", 32 * 1024 * 1024 * 1024, "OTHER Backup Drive"),
        ] {
            let Err(why) = same_disk(&was, &now) else {
                panic!("{now:?} should not have passed for {was:?}");
            };
            assert!(why.contains("not the disk that was confirmed"), "{why}");
            assert!(why.contains("Nothing was written"), "{why}");
        }
    }

    /// An app that sees exactly `disks`, at a path no real machine has, so that a test
    /// that went further than it means to could not reach a disk.
    fn app_seeing(label: &str, disks: Vec<crate::disks::Disk>) -> crate::api::App {
        crate::api::App::new(
            oubliette_catalog::Catalog::from_toml(crate::BUILTIN_CATALOG)
                .expect("the built-in catalog parses"),
            std::env::temp_dir().join(format!("oubliette-{label}-{}", std::process::id())),
        )
        .with_disks(disks)
    }

    /// The test disk's path: nothing on any machine is called this.
    const SWAPPED: &str = "/dev/oubliette-test-swapped";

    /// An install request for [`SWAPPED`], as the page sends one, with the size the
    /// page was showing for it: the first image in the catalog, with no persistence,
    /// so that it needs no passphrase and its plan needs nothing but the catalog.
    fn request_for(app: &crate::api::App, shown_bytes: u64) -> JobRequest {
        let first = app
            .catalog
            .entries
            .first()
            .expect("the catalog lists something");
        JobRequest {
            plan: crate::api::PlanRequest {
                device: SWAPPED.into(),
                name: "test".into(),
                selections: vec![crate::api::SelectionRef {
                    source: crate::api::SourceRef::Catalog(first.id.clone()),
                    encryption: oubliette_catalog::Encryption::None,
                    persistence_bytes: 0,
                }],
                shared_persistence_bytes: 0,
                include_duress: false,
                decoy_bytes: 0,
                vault_slots: 8,
                device_bytes: shown_bytes,
            },
            passphrases: std::collections::HashMap::new(),
            confirm_device: SWAPPED.into(),
            overwrite_installer: false,
        }
    }

    #[test]
    fn an_install_is_refused_when_its_disk_is_not_the_size_the_page_showed() {
        /* The disk-swap guard's first link, where it is used rather than as a free
         * function: the page sends the size it showed, and `admit` compares the disk
         * now at the path with it. A stick unplugged during the passphrase step frees
         * its kernel name for whatever is plugged in next; planned against the
         * newcomer, the install would wipe it. Changing the `as_shown(...)?` in
         * `admit` to ignore its answer used to pass every test. */
        const GIB: u64 = 1024 * 1024 * 1024;
        let app = app_seeing("swap-start", vec![disk(SWAPPED, 32 * GIB, "Newcomer")]);
        let Err(why) = admit(&app, request_for(&app, 64 * GIB)) else {
            panic!("an install was admitted onto a disk of another size than the page showed");
        };
        assert!(why.contains("not the disk that was chosen"), "{why}");
        // The refusal is about the size: the same request, sized as the disk is, gets
        // past it.
        if let Err(why) = admit(&app, request_for(&app, 32 * GIB)) {
            panic!("the disk the page showed was refused: {why}");
        }
    }

    #[test]
    fn the_check_before_the_wipe_refuses_a_disk_that_is_not_the_one_confirmed() {
        /* The disk-swap guard's last link: `run` asks `check_target` once more just
         * before provisioning, with the disk `admit` checked, and `check_target` must
         * compare the two. Its `same_disk(...)?` could be made to ignore its answer
         * with every test still passing. Same size, another model: a different disk. */
        const GIB: u64 = 1024 * 1024 * 1024;
        let confirmed = disk(SWAPPED, 32 * GIB, "Confirmed Stick");
        let app = app_seeing("swap-run", vec![disk(SWAPPED, 32 * GIB, "Newcomer")]);
        let Err(why) = check_target(&app, SWAPPED, Some(&confirmed), false) else {
            panic!("a disk that is not the confirmed one passed the check before the wipe");
        };
        assert!(why.contains("not the disk that was confirmed"), "{why}");
        let app = app_seeing("swap-run-same", vec![confirmed.clone()]);
        if let Err(why) = check_target(&app, SWAPPED, Some(&confirmed), false) {
            panic!("the confirmed disk itself was refused: {why}");
        }
    }

    /// A public manifest naming some images, the way `provision::run` hands one on.
    fn public_manifest(names: &[&str]) -> (oubliette_manifest::PublicManifest, String) {
        let public = oubliette_manifest::PublicManifest {
            format_version: oubliette_manifest::FORMAT_VERSION,
            name: "test".into(),
            layout: oubliette_manifest::LayoutSpec::for_device(32 * 1024 * 1024 * 1024),
            vault_slots: 8,
            kdf: oubliette_manifest::KdfSpec::default(),
            vault_salt: "ab".repeat(oubliette_vault::VAULT_SALT_LEN),
            isos: names
                .iter()
                .enumerate()
                .map(|(i, name)| oubliette_manifest::IsoEntry {
                    path: (*name).into(),
                    bytes: 1024,
                    sha256: format!("{i:02x}").repeat(32),
                    recipe: oubliette_manifest::BootRecipe::Casper,
                    volume_id: None,
                    has_loopback_cfg: false,
                    label: None,
                    extra_cmdline: None,
                })
                .collect(),
        };
        let toml = public.to_toml().expect("serialize");
        (public, toml)
    }

    #[test]
    fn copying_writes_the_checksum_list_the_boot_menu_checks() {
        // The boot menu this installer writes offers "Check the N image(s) on this
        // stick", and that entry reads `sha256sums` next to the images. The
        // command-line path writes the list in `copy-images`; the GUI path mounted the
        // payload, copied the images and the manifest, and wrote no list at all -- so
        // on every stick made by the installer the verification entry had nothing to
        // check against, and said so at the one moment a reader wanted an answer.
        let dir = std::env::temp_dir().join("oubliette-copy-images-sums");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let source = dir.join("source.iso");
        std::fs::write(&source, b"not really an iso").expect("write");

        let (public, toml) = public_manifest(&["alpine.iso", "fedora.iso"]);
        let images = vec![
            (source.clone(), "alpine.iso".to_string()),
            (source.clone(), "fedora.iso".to_string()),
        ];
        let job = Job::new();
        copy_images(&job, &dir, &images, &toml).expect("copy");

        // Named through the same constant the menu generator is given, so the list
        // cannot end up in a directory the menu does not look in.
        let iso_dir = dir.join(oubliette_cli::payload::ISO_DIR);
        let sums = iso_dir.join(oubliette_boot::SHA256SUMS_NAME);
        let got =
            std::fs::read_to_string(&sums).unwrap_or_else(|e| panic!("{}: {e}", sums.display()));
        assert_eq!(got, oubliette_boot::sha256sums(&public), "{got}");

        // And it is not empty, which is the one case GRUB's `hashsum --check` passes
        // while verifying nothing.
        assert!(!got.is_empty());
        for (_, name) in &images {
            assert!(iso_dir.join(name).exists(), "{name} was not copied");
            assert!(got.contains(name), "{name} is not in the list: {got}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
