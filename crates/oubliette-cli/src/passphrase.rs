//! Getting a passphrase without it ending up somewhere it should not.
//!
//! Three sources, in order of how much we trust them:
//!
//! - A terminal prompt with echo disabled. The default for interactive use.
//! - A file, for scripted provisioning.
//! - stdin, for pipelines.
//!
//! Echo is suppressed by shelling out to `stty`, which avoids both an `unsafe` termios
//! call and a dependency we would then have to audit and account for. The trade
//! is two subprocesses per prompt, which is irrelevant on a path that runs once and
//! waits for a human anyway.
//!
//! Echo is restored even if reading fails: a tool that leaves the user's terminal
//! silent after an error is its own small disaster.

use std::io::{BufRead, Write};
use std::path::Path;

use zeroize::Zeroizing;

/// Why a passphrase could not be obtained.
#[derive(Debug, thiserror::Error)]
pub enum PassphraseError {
    /// Reading failed.
    #[error("could not read a passphrase: {0}")]
    Io(#[from] std::io::Error),
    /// The passphrase was empty.
    #[error("an empty passphrase is not accepted")]
    Empty,
    /// The two entries did not match.
    #[error("the two entries did not match")]
    Mismatch,
    /// A passphrase file was unreadable.
    #[error("could not read the passphrase file {path}: {source}")]
    File {
        /// The path.
        path: String,
        /// Underlying error.
        source: std::io::Error,
    },
}

/// Where to get a passphrase.
#[derive(Debug, Clone)]
pub enum Source {
    /// Prompt on the terminal with echo off.
    Prompt,
    /// Read the first line of a file.
    File(std::path::PathBuf),
    /// Read the first line of stdin.
    Stdin,
}

/// Strip exactly one trailing newline, and a CR before it.
///
/// Only one: a passphrase may legitimately end in whitespace, and silently trimming it
/// would make a correct passphrase fail with no explanation. `echo -n` versus `echo`
/// is the common case and this handles it without eating anything else.
fn strip_one_newline(mut v: Vec<u8>) -> Vec<u8> {
    if v.last() == Some(&b'\n') {
        v.pop();
        if v.last() == Some(&b'\r') {
            v.pop();
        }
    }
    v
}

/// Read every passphrase from a file, one per line.
///
/// Needed because provisioning wants a different passphrase per container, and
/// [`read`] deliberately returns the *first* line of a file — so calling it once per
/// container hands every container the same passphrase. That bug shipped briefly and
/// was caught by driving the real helper against a provisioned stick: three containers
/// had been sealed with the same passphrase, which among other things makes the duress
/// passphrase identical to the real one. A stick like that is worse than one with no
/// duress passphrase at all.
///
/// Blank lines are skipped so a trailing newline does not count as an entry. A
/// comment syntax is deliberately not supported: `#` is a perfectly good passphrase
/// character and silently dropping a line that starts with one would be worse than
/// having no comments.
pub fn read_all(path: &Path) -> Result<Vec<Zeroizing<Vec<u8>>>, PassphraseError> {
    let raw = std::fs::read(path).map_err(|source| PassphraseError::File {
        path: path.display().to_string(),
        source,
    })?;
    let mut out = Vec::new();
    for line in raw.split(|&b| b == b'\n') {
        let mut line = line.to_vec();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        if line.is_empty() {
            continue;
        }
        out.push(Zeroizing::new(line));
    }
    if out.is_empty() {
        return Err(PassphraseError::Empty);
    }
    Ok(out)
}

/// Read a passphrase from `source`.
pub fn read(source: &Source, prompt: &str) -> Result<Zeroizing<Vec<u8>>, PassphraseError> {
    let bytes = match source {
        Source::Prompt => prompt_no_echo(prompt)?,
        Source::File(path) => {
            let raw = std::fs::read(path).map_err(|source| PassphraseError::File {
                path: path.display().to_string(),
                source,
            })?;
            // A passphrase file conventionally holds one line.
            let first = raw.split(|&b| b == b'\n').next().unwrap_or(&[]).to_vec();
            let mut first = first;
            if first.last() == Some(&b'\r') {
                first.pop();
            }
            first
        }
        Source::Stdin => {
            let mut line = Vec::new();
            std::io::stdin().lock().read_until(b'\n', &mut line)?;
            strip_one_newline(line)
        }
    };
    if bytes.is_empty() {
        return Err(PassphraseError::Empty);
    }
    Ok(Zeroizing::new(bytes))
}

/// Read a passphrase twice and require the entries to match.
pub fn read_confirmed(
    source: &Source,
    prompt: &str,
) -> Result<Zeroizing<Vec<u8>>, PassphraseError> {
    let first = read(source, prompt)?;
    // Only a terminal prompt can be asked twice; a file or a pipe has one value.
    if !matches!(source, Source::Prompt) {
        return Ok(first);
    }
    let second = read(source, "Repeat the same passphrase: ")?;
    if first.as_slice() != second.as_slice() {
        return Err(PassphraseError::Mismatch);
    }
    Ok(first)
}

/// Toggle terminal echo via `stty`. Best effort; a failure is not fatal because the
/// alternative is refusing to accept a passphrase at all.
fn set_echo(on: bool) {
    let _ = std::process::Command::new("stty")
        .arg(if on { "echo" } else { "-echo" })
        .stdin(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}

/// Prompt with echo disabled.
fn prompt_no_echo(prompt: &str) -> Result<Vec<u8>, std::io::Error> {
    let mut err = std::io::stderr();
    // The prompt goes to stderr so that stdout stays usable for machine-readable
    // output, and so `oubliette plan > file` does not swallow the prompt.
    write!(err, "{prompt}")?;
    err.flush()?;

    set_echo(false);
    let mut line = Vec::new();
    let read_result = std::io::stdin().lock().read_until(b'\n', &mut line);
    set_echo(true);
    let _ = writeln!(err);
    read_result?;

    Ok(strip_one_newline(line))
}

/// Read a passphrase file path or fall back to prompting.
pub fn source_from_args(file: Option<&Path>, from_stdin: bool) -> Source {
    match (file, from_stdin) {
        (Some(p), _) => Source::File(p.to_path_buf()),
        (None, true) => Source::Stdin,
        (None, false) => Source::Prompt,
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "assertions are the point in tests"
)]
mod tests {
    use super::*;

    #[test]
    fn strips_exactly_one_trailing_newline() {
        // Trimming more would make a passphrase ending in whitespace fail for no
        // visible reason.
        assert_eq!(strip_one_newline(b"secret\n".to_vec()), b"secret");
        assert_eq!(strip_one_newline(b"secret\r\n".to_vec()), b"secret");
        assert_eq!(strip_one_newline(b"secret".to_vec()), b"secret");
        assert_eq!(strip_one_newline(b"secret \n".to_vec()), b"secret ");
        assert_eq!(strip_one_newline(b"secret\n\n".to_vec()), b"secret\n");
        assert_eq!(strip_one_newline(b"\n".to_vec()), b"");
    }

    #[test]
    fn reads_the_first_line_of_a_file() {
        let p = std::env::temp_dir().join("oubliette-pass-file");
        std::fs::write(&p, b"the passphrase\nignored second line\n").expect("write");
        let got = read(&Source::File(p.clone()), "unused").expect("read");
        assert_eq!(got.as_slice(), b"the passphrase");
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn a_file_with_no_trailing_newline_works() {
        let p = std::env::temp_dir().join("oubliette-pass-file-bare");
        std::fs::write(&p, b"no newline here").expect("write");
        assert_eq!(
            read(&Source::File(p.clone()), "x")
                .expect("read")
                .as_slice(),
            b"no newline here"
        );
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn rejects_an_empty_passphrase() {
        let p = std::env::temp_dir().join("oubliette-pass-empty");
        std::fs::write(&p, b"\n").expect("write");
        assert!(matches!(
            read(&Source::File(p.clone()), "x").expect_err("should reject"),
            PassphraseError::Empty
        ));
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn a_missing_file_names_itself() {
        let err = read(&Source::File("/nonexistent/oubliette-pass".into()), "x")
            .expect_err("should fail");
        assert!(
            err.to_string().contains("/nonexistent/oubliette-pass"),
            "{err}"
        );
    }

    #[test]
    fn confirmation_is_skipped_for_non_interactive_sources() {
        // A file or a pipe holds one value; asking twice would just fail.
        let p = std::env::temp_dir().join("oubliette-pass-confirm");
        std::fs::write(&p, b"once").expect("write");
        let got = read_confirmed(&Source::File(p.clone()), "x").expect("read");
        assert_eq!(got.as_slice(), b"once");
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn read_all_returns_one_passphrase_per_line() {
        // The bug this exists to prevent: provisioning three containers from a
        // three-line file must give three DIFFERENT passphrases.
        let p = std::env::temp_dir().join("oubliette-pass-multi");
        std::fs::write(&p, b"first one\nsecond one\nthird one\n").expect("write");
        let all = read_all(&p).expect("read");
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].as_slice(), b"first one");
        assert_eq!(all[1].as_slice(), b"second one");
        assert_eq!(all[2].as_slice(), b"third one");
        // All distinct, which is the property that matters.
        assert_ne!(all[0].as_slice(), all[1].as_slice());
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn read_all_skips_blank_lines_but_keeps_hashes_and_spaces() {
        // '#' is a fine passphrase character; dropping such a line would silently
        // shift every subsequent container's passphrase.
        let p = std::env::temp_dir().join("oubliette-pass-multi-odd");
        std::fs::write(&p, b"a\n\n#not a comment\n with spaces \n\n").expect("write");
        let all = read_all(&p).expect("read");
        assert_eq!(all.len(), 3);
        assert_eq!(all[1].as_slice(), b"#not a comment");
        assert_eq!(all[2].as_slice(), b" with spaces ");
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn read_all_handles_crlf_and_a_missing_final_newline() {
        let p = std::env::temp_dir().join("oubliette-pass-multi-crlf");
        std::fs::write(&p, b"one\r\ntwo").expect("write");
        let all = read_all(&p).expect("read");
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].as_slice(), b"one");
        assert_eq!(all[1].as_slice(), b"two");
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn read_all_rejects_an_empty_file() {
        let p = std::env::temp_dir().join("oubliette-pass-multi-empty");
        std::fs::write(&p, b"\n\n").expect("write");
        assert!(matches!(
            read_all(&p).expect_err("should reject"),
            PassphraseError::Empty
        ));
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn read_returns_only_the_first_line_which_is_why_read_all_exists() {
        // Documenting the asymmetry, since confusing the two was the bug.
        let p = std::env::temp_dir().join("oubliette-pass-first-only");
        std::fs::write(&p, b"first\nsecond\n").expect("write");
        assert_eq!(
            read(&Source::File(p.clone()), "x")
                .expect("read")
                .as_slice(),
            b"first"
        );
        assert_eq!(read_all(&p).expect("read_all").len(), 2);
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn source_selection_prefers_an_explicit_file() {
        assert!(matches!(
            source_from_args(Some(Path::new("/tmp/p")), true),
            Source::File(_)
        ));
        assert!(matches!(source_from_args(None, true), Source::Stdin));
        assert!(matches!(source_from_args(None, false), Source::Prompt));
    }
}
