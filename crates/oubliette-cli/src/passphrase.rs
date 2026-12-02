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
//!
//! # What a passphrase may contain
//!
//! Whatever source it comes from here, a passphrase is the bytes somebody will have to
//! type at the boot prompt later, and the boot prompt is the narrowest reader in the
//! system. `boot/initramfs/prompt.sh` reads one line from the console with
//! `IFS= read -r`, or takes plymouth's answer, and hands the helper the bytes with no
//! line ending. The console is in canonical mode, so Enter ends the line, a carriage
//! return is turned into one on the way in, and the other control characters are acted
//! on -- end of input, erase -- rather than passed along. And the keys produce whatever
//! the console keymap says they do, which is whatever that distribution's initramfs
//! loaded: nothing on the stick loads one, and on most of the systems a stick boots
//! that is the kernel's built-in US map. So the only passphrases that can ever be typed
//! at boot are single lines of the characters every keymap can produce -- letters,
//! digits, space and ASCII punctuation -- and even those come out of a non-US keyboard
//! as the US layout reads its keys, which docs/INSTALLING.md tells the person.
//!
//! [`check`] is that rule, and the places where a passphrase is *chosen* apply it:
//! [`read_all`] and [`read_confirmed`], which `provision` uses, and the installer's
//! `start`, whose passphrases come from a web page rather than through this module.
//! Before the rule, the readers stripped one line ending and took the rest as given,
//! so "secret\r\r\n" -- a Windows text file converted twice -- sealed a container with
//! a carriage return in its passphrase that no boot prompt could reproduce, and a
//! passphrase with an accented letter in it sealed one the prompt could reproduce only
//! under a keymap that has the key. The helper is deliberately silent about why a
//! passphrase did not match, so the person found out after the wipe and the fill, with
//! nothing to go on.
//!
//! [`read`], which `unlock` uses, is the one place a passphrase is presented rather
//! than chosen, and it applies only the emptiness part. A container sealed before the
//! rule existed, or by anything else, has to stay openable from a host: either the
//! bytes match a slot or they do not, and the probe is what decides. `unlock` warns
//! when the bytes break the rule, so that a carriage return left behind by a converted
//! file is named rather than silently probed.
//!
//! # Line endings, and which line of a file counts
//!
//! Every reader here turns what it was given into the same bytes before anything else
//! looks at them, because the bytes are what the container is sealed with and what has
//! to be reproduced to open it. Two rules, applied by every source alike:
//!
//! - One line ending is stripped from the end, and only one: a line feed, then a
//!   carriage return. That covers `\n`, `\r\n` and a bare `\r` -- the three endings a
//!   text file or a pipe can have -- with one function, `strip_line_ending`. It used
//!   to be two: the file reader dropped a trailing carriage return whether or not a
//!   line feed followed it, while the stdin reader dropped one only after a line feed.
//!   So a stick provisioned from a passphrase file written with `printf 'secret\r'`, or
//!   saved by an editor using CR line endings, opened with `--passphrase-file` and
//!   silently failed with `--passphrase-stdin` fed the same file: the CR was still on
//!   the bytes that reached the container.
//! - A file's blank lines are skipped, and the first line that is not blank is the
//!   first passphrase. [`read_all`] always did this, so that a trailing newline is not
//!   an entry; the single-passphrase file reader took the first `\n`-separated piece
//!   literally, so a file with a leading blank line provisioned a stick and was then
//!   refused by `unlock --passphrase-file` as an empty passphrase. Both now go through
//!   `lines`.

use std::io::{BufRead, Write};
use std::path::Path;

use zeroize::Zeroizing;

/// Why a passphrase could not be obtained.
#[derive(Debug, thiserror::Error)]
pub enum PassphraseError {
    /// Reading failed.
    #[error("could not read a passphrase: {0}")]
    Io(#[from] std::io::Error),
    /// The bytes break the rule in [`check`]; the clause says which byte and why.
    #[error("the passphrase {0}")]
    Refused(Refusal),
    /// One line of a passphrase file breaks the rule in [`check`].
    #[error("{path}, line {line}: the passphrase {why}")]
    RefusedLine {
        /// The path.
        path: String,
        /// The line's position in the file, blank lines counted, as an editor shows it.
        line: usize,
        /// Which byte, and why the boot prompt could not deliver it.
        why: Refusal,
    },
    /// A passphrase file has no line that is not blank.
    #[error("{path} holds no passphrase: every line in it is blank")]
    NoLines {
        /// The path.
        path: String,
    },
    /// The two entries did not match.
    #[error("the two entries did not match")]
    Mismatch,
    /// Ctrl-C at the prompt. See `prompt_no_echo` for why it arrives as an error and
    /// not as a signal.
    #[error("cancelled at the passphrase prompt")]
    Cancelled,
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

/// What is wrong with a passphrase's bytes: the one rule every place that chooses a
/// passphrase applies, and the reason, in the words the person reads.
///
/// Displays as the clause after a subject -- "contains a line break, which ..." -- so
/// that the command-line tool can say "the passphrase contains ..." and the installer
/// "the passphrase for the work container contains ...": the same rule in the same
/// words, and the one difference between them is whose passphrase it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Nothing was left once the line ending was stripped.
    Empty,
    /// A line feed. Only a pipe or a file can put one inside a passphrase; the line
    /// readers stop at the first, so this is reached through `read_all` and the
    /// installer.
    LineFeed,
    /// A carriage return, anywhere in the bytes. One left at the end by "secret\r\r\n",
    /// a Windows text file converted twice, is the way this was first seen.
    CarriageReturn,
    /// Any other ASCII control character: 0x00 to 0x1F, or 0x7F. Carries the byte so
    /// the message can say which, and name a tab, the likely one.
    Control(u8),
    /// A byte outside ASCII: part of a character the US keymap, which the boot prompt
    /// is likely running under, may have no key for. The byte is not carried: it is
    /// a piece of the passphrase, and the message is better without it.
    NonAscii,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => f.write_str("is empty"),
            Self::LineFeed => f.write_str(concat!(
                "contains a line break, which the boot prompt could never deliver: it ",
                "reads one line from the console, and Enter is what ends it",
            )),
            Self::CarriageReturn => f.write_str(concat!(
                "contains a carriage return, which the boot prompt could never deliver: ",
                "the console turns Enter into the end of the line, so no keystroke puts ",
                "one inside a passphrase (a file with Windows line endings that was ",
                "converted twice is the usual source of one)",
            )),
            Self::Control(b'\t') => f.write_str(concat!(
                "contains a tab, which the boot prompt cannot be relied on to deliver: ",
                "the console acts on control characters -- end of line, end of input, ",
                "erase -- rather than passing them on",
            )),
            Self::Control(b) => write!(
                f,
                concat!(
                    "contains a control character (byte 0x{:02X}), which the boot prompt ",
                    "cannot be relied on to deliver: the console acts on control ",
                    "characters -- end of line, end of input, erase -- rather than ",
                    "passing them on",
                ),
                b
            ),
            Self::NonAscii => f.write_str(concat!(
                "contains a character outside ASCII, which the boot prompt may not be ",
                "able to type: it reads the console under whatever keymap that system's ",
                "initramfs loaded, often the kernel's built-in US layout, so letters, ",
                "digits, space and ASCII punctuation are the only characters every ",
                "keymap can produce",
            )),
        }
    }
}

/// Check that `bytes`, with their line ending already stripped, are a passphrase the
/// boot prompt could deliver: not empty, no control character, nothing outside ASCII.
///
/// The first offending byte decides, in byte order, so a message names one problem.
/// The module comment has why the rule exists and where it is applied.
pub fn check(bytes: &[u8]) -> Result<(), Refusal> {
    if bytes.is_empty() {
        return Err(Refusal::Empty);
    }
    for &b in bytes {
        match b {
            b'\n' => return Err(Refusal::LineFeed),
            b'\r' => return Err(Refusal::CarriageReturn),
            0x00..=0x1F | 0x7F => return Err(Refusal::Control(b)),
            0x80.. => return Err(Refusal::NonAscii),
            _ => {}
        }
    }
    Ok(())
}

/// Strip one line ending from the end of `v`: one line feed, then one carriage return.
///
/// One function for every reader, so that `\n`, `\r\n` and a bare `\r` are the same
/// ending whether the bytes came from a file, a pipe or the terminal; the module
/// comment has what happened when the file and stdin readers disagreed about a bare
/// `\r`. Written as two independent pops rather than a CR-only-after-LF rule, because
/// the independent form is the one that covers all three endings.
///
/// Only one ending: a passphrase may legitimately end in whitespace, and silently
/// trimming it would make a correct passphrase fail with no explanation. `echo -n`
/// versus `echo` is the common case and this handles it without eating anything else.
/// What is left over is left over: "secret\r\r\n", which a Windows text file converted
/// twice can hold, becomes "secret\r" and is not guessed at here.
fn strip_line_ending(mut v: Vec<u8>) -> Vec<u8> {
    if v.last() == Some(&b'\n') {
        v.pop();
    }
    if v.last() == Some(&b'\r') {
        v.pop();
    }
    v
}

/// Read a passphrase file whole, naming it if that fails.
fn read_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, PassphraseError> {
    std::fs::read(path)
        .map(Zeroizing::new)
        .map_err(|source| PassphraseError::File {
            path: path.display().to_string(),
            source,
        })
}

/// The lines of a passphrase file that are not blank, each with its line ending
/// stripped, numbered as an editor would number them.
///
/// Shared by [`read_all`] and the file arm of [`read`], so that the two cannot
/// disagree about which line is the first passphrase: they did, and the module comment
/// says how. The number is the line's position in the file, blank lines included, so
/// that a message about line 3 points at line 3 of the file and not at the third entry.
fn lines(raw: &[u8]) -> impl Iterator<Item = (usize, Zeroizing<Vec<u8>>)> + '_ {
    raw.split(|&b| b == b'\n')
        .enumerate()
        .map(|(i, line)| (i + 1, Zeroizing::new(strip_line_ending(line.to_vec()))))
        .filter(|(_, line)| !line.is_empty())
}

/// A passphrase that arrived as one line, from a pipe or the terminal.
///
/// Only emptiness is refused here: this is on the path `unlock` reads through, and the
/// module comment says why an opener takes the rest of the bytes as given.
fn one_line(line: Vec<u8>) -> Result<Zeroizing<Vec<u8>>, PassphraseError> {
    let line = Zeroizing::new(strip_line_ending(line));
    if line.is_empty() {
        return Err(PassphraseError::Refused(Refusal::Empty));
    }
    Ok(line)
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
///
/// Every line is held to [`check`], and a refusal names the line, counted as an editor
/// counts them: this is where a passphrase is chosen, and the module comment says what
/// a stick sealed with the wrong bytes costs.
pub fn read_all(path: &Path) -> Result<Vec<Zeroizing<Vec<u8>>>, PassphraseError> {
    let raw = read_file(path)?;
    let mut out = Vec::new();
    for (number, line) in lines(&raw) {
        check(&line).map_err(|why| PassphraseError::RefusedLine {
            path: path.display().to_string(),
            line: number,
            why,
        })?;
        out.push(line);
    }
    if out.is_empty() {
        return Err(PassphraseError::NoLines {
            path: path.display().to_string(),
        });
    }
    Ok(out)
}

/// Read a passphrase from `source`, to present to a container that exists.
///
/// The line ending is stripped and an empty passphrase is refused; the rest of
/// [`check`] is not applied, because this is the opener's reader and a container sealed
/// before the rule, or by anything else, must stay openable. `unlock` warns instead.
/// [`read_confirmed`] is the chooser's reader and applies the whole rule.
pub fn read(source: &Source, prompt: &str) -> Result<Zeroizing<Vec<u8>>, PassphraseError> {
    match source {
        Source::Prompt => one_line(prompt_no_echo(prompt)?),
        Source::File(path) => {
            let raw = read_file(path)?;
            // A passphrase file conventionally holds one line. The first line that is
            // not blank is the one, exactly as `read_all` would count it: the file
            // provisioning was given has to open the first container through this arm.
            let first = lines(&raw).next().map(|(_, first)| first);
            first.ok_or_else(|| PassphraseError::NoLines {
                path: path.display().to_string(),
            })
        }
        Source::Stdin => {
            let mut line = Vec::new();
            std::io::stdin().lock().read_until(b'\n', &mut line)?;
            one_line(line)
        }
    }
}

/// Read a passphrase that is being chosen: twice, from a terminal, with the entries
/// required to match, and held to [`check`] before the second entry is asked for, so
/// that nobody retypes a passphrase that was going to be refused.
pub fn read_confirmed(
    source: &Source,
    prompt: &str,
) -> Result<Zeroizing<Vec<u8>>, PassphraseError> {
    let first = read(source, prompt)?;
    check(&first).map_err(PassphraseError::Refused)?;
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

/// Run `stty` on the terminal this reads from. Best effort: a failure is not fatal,
/// because the alternative is refusing to accept a passphrase at all.
fn stty(args: &[&str]) {
    let _ = std::process::Command::new("stty")
        .args(args)
        .stdin(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}

/// The terminal's settings as `stty -g` writes them, to be handed back to `stty`
/// unchanged. `None` when stdin is not a terminal, which is then left alone.
fn terminal_settings() -> Option<String> {
    let out = std::process::Command::new("stty")
        .arg("-g")
        .stdin(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let saved = String::from_utf8(out.stdout).ok()?.trim().to_string();
    (!saved.is_empty()).then_some(saved)
}

/// What Ctrl-C arrives as while the prompt has the terminal: ETX, the byte the key
/// sends, made a line ending with `stty eol ^C`. See [`prompt_no_echo`].
const CTRL_C: u8 = 0x03;

/// Read up to and including a newline, or a Ctrl-C, or the end of the input. Returns
/// the bytes and whether it was Ctrl-C that ended them.
fn read_line_or_cancel(input: &mut impl BufRead) -> std::io::Result<(Vec<u8>, bool)> {
    let mut line = Vec::new();
    loop {
        let buf = input.fill_buf()?;
        if buf.is_empty() {
            return Ok((line, false));
        }
        if let Some(at) = buf.iter().position(|&b| b == b'\n' || b == CTRL_C) {
            let cancelled = buf[at] == CTRL_C;
            line.extend_from_slice(&buf[..=at]);
            input.consume(at + 1);
            return Ok((line, cancelled));
        }
        let taken = buf.len();
        line.extend_from_slice(buf);
        input.consume(taken);
    }
}

/// Prompt with echo disabled.
///
/// Ctrl-C is how anyone backs out of a prompt, and it used to leave their terminal with
/// echo off: the signal killed the process between `stty -echo` and `stty echo`, and
/// everything typed afterwards, into any program, was invisible until `stty echo` or
/// `reset`. Nothing in a program that forbids `unsafe` can catch the signal to put the
/// terminal back, so the terminal is asked not to send it: `-isig` makes the signal
/// keys ordinary input, and `eol ^C` makes Ctrl-C end the line, so it arrives at once
/// rather than with the next Enter. Whatever was read, the settings saved beforehand
/// with `stty -g` are put back exactly, and a Ctrl-C comes out as
/// [`PassphraseError::Cancelled`], which the command reports and exits on like any
/// other error -- after the terminal is itself again.
fn prompt_no_echo(prompt: &str) -> Result<Vec<u8>, PassphraseError> {
    let mut err = std::io::stderr();
    // The prompt goes to stderr so that stdout stays usable for machine-readable
    // output, and so `oubliette plan > file` does not swallow the prompt.
    write!(err, "{prompt}")?;
    err.flush()?;

    let saved = terminal_settings();
    if saved.is_some() {
        stty(&["-echo", "-isig", "eol", "^C"]);
    }
    let read_result = read_line_or_cancel(&mut std::io::stdin().lock());
    if let Some(saved) = &saved {
        stty(&[saved.as_str()]);
    }
    let _ = writeln!(err);
    let (line, cancelled) = read_result?;
    if cancelled {
        // What was typed before the Ctrl-C is part of a passphrase all the same.
        drop(Zeroizing::new(line));
        return Err(PassphraseError::Cancelled);
    }
    Ok(line)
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
    fn a_ctrl_c_ends_the_line_and_says_so() {
        /* With `eol ^C` the terminal hands over a line that ends in ETX as soon as
         * Ctrl-C is pressed, which is what `prompt_no_echo` cancels on. A newline is a
         * passphrase as before, and so is the end of the input. */
        let read =
            |bytes: &[u8]| read_line_or_cancel(&mut std::io::Cursor::new(bytes.to_vec())).unwrap();
        assert_eq!(read(b"secret\n"), (b"secret\n".to_vec(), false));
        assert_eq!(read(b"sec\x03"), (b"sec\x03".to_vec(), true));
        assert_eq!(read(b"\x03"), (b"\x03".to_vec(), true));
        assert_eq!(read(b"no ending"), (b"no ending".to_vec(), false));
        // The first ending decides; what follows is the next line's.
        assert_eq!(read(b"a\nb\x03"), (b"a\n".to_vec(), false));
        assert_eq!(read(b"a\x03b\n"), (b"a\x03".to_vec(), true));
        // Across reads: a reader that hands the bytes over one at a time.
        let mut slow =
            std::io::BufReader::with_capacity(1, std::io::Cursor::new(b"abc\x03".to_vec()));
        assert_eq!(
            read_line_or_cancel(&mut slow).unwrap(),
            (b"abc\x03".to_vec(), true)
        );
    }

    #[test]
    fn strips_exactly_one_line_ending() {
        // Trimming more would make a passphrase ending in whitespace fail for no
        // visible reason.
        assert_eq!(strip_line_ending(b"secret\n".to_vec()), b"secret");
        assert_eq!(strip_line_ending(b"secret\r\n".to_vec()), b"secret");
        assert_eq!(strip_line_ending(b"secret\r".to_vec()), b"secret");
        assert_eq!(strip_line_ending(b"secret".to_vec()), b"secret");
        assert_eq!(strip_line_ending(b"secret \n".to_vec()), b"secret ");
        assert_eq!(strip_line_ending(b"secret\n\n".to_vec()), b"secret\n");
        // A second carriage return is not an ending: it is left for the caller to see.
        assert_eq!(strip_line_ending(b"secret\r\r\n".to_vec()), b"secret\r");
        assert_eq!(strip_line_ending(b"\n".to_vec()), b"");
    }

    /// What the stdin arm of `read` and the prompt hand their line to. A unit test
    /// cannot type into the process's stdin, so this is the seam the comparisons below
    /// use for it; `read` calls nothing else on that path.
    fn via_stdin(line: &[u8]) -> Vec<u8> {
        one_line(line.to_vec()).expect("a non-empty line").to_vec()
    }

    fn via_file(name: &str, content: &[u8]) -> Result<Vec<u8>, PassphraseError> {
        let p = std::env::temp_dir().join(name);
        std::fs::write(&p, content).expect("write");
        let got = read(&Source::File(p.clone()), "unused").map(|z| z.to_vec());
        std::fs::remove_file(&p).ok();
        got
    }

    fn via_read_all(name: &str, content: &[u8]) -> Result<Vec<Vec<u8>>, PassphraseError> {
        let p = std::env::temp_dir().join(name);
        std::fs::write(&p, content).expect("write");
        let got = read_all(&p).map(|all| all.iter().map(|z| z.to_vec()).collect());
        std::fs::remove_file(&p).ok();
        got
    }

    #[test]
    fn the_same_bytes_come_out_of_every_reader() {
        // The container is sealed with whatever `read_all` produced and opened with
        // whatever `read` produces, from a file or from stdin, so the three must agree
        // on every ending a text file or a pipe can have. They did not: see the next
        // test for the one they disagreed on.
        for (i, content) in [
            &b"secret\n"[..],
            b"secret\r\n",
            b"secret\r",
            b"secret",
            b"secret \n",
            b" #odd $chars \"here\" \n",
        ]
        .iter()
        .enumerate()
        {
            let want = strip_line_ending(content.to_vec());
            assert_eq!(
                via_file(&format!("oubliette-pass-same-{i}"), content).expect("file"),
                want,
                "the file reader disagreed on {content:?}"
            );
            assert_eq!(
                via_stdin(content),
                want,
                "the stdin reader disagreed on {content:?}"
            );
            assert_eq!(
                via_read_all(&format!("oubliette-pass-same-all-{i}"), content).expect("read_all"),
                vec![want.clone()],
                "read_all disagreed on {content:?}"
            );
        }
    }

    #[test]
    fn a_lone_trailing_carriage_return_is_a_line_ending_for_every_reader() {
        // `printf 'secret\r' > pw`, or a file saved with CR line endings. The file
        // reader stripped it and the stdin reader kept it, so a stick provisioned from
        // the file opened with --passphrase-file and failed with --passphrase-stdin.
        assert_eq!(
            via_stdin(b"secret\r"),
            b"secret",
            "the stdin reader kept a lone trailing carriage return"
        );
        assert_eq!(
            via_file("oubliette-pass-lone-cr", b"secret\r").expect("file"),
            b"secret",
            "the file reader kept a lone trailing carriage return"
        );
        assert_eq!(
            via_read_all("oubliette-pass-lone-cr-all", b"secret\r").expect("read_all"),
            vec![b"secret".to_vec()]
        );
    }

    #[test]
    fn a_leading_blank_line_is_skipped_by_both_file_readers() {
        // `read_all` skipped it and provisioned the stick; `read` took the first
        // `\n`-separated piece, which was empty, and refused to unlock it.
        let content = b"\nsecret\n";
        assert_eq!(
            via_read_all("oubliette-pass-blank-first-all", content).expect("read_all"),
            vec![b"secret".to_vec()]
        );
        assert_eq!(
            via_file("oubliette-pass-blank-first", content)
                .expect("the unlock reader must find the line provisioning used"),
            b"secret"
        );
    }

    #[test]
    fn a_file_of_blank_lines_names_itself_in_both_readers() {
        let content = b"\n\r\n\n";
        for err in [
            via_file("oubliette-pass-all-blank", content).expect_err("blank"),
            via_read_all("oubliette-pass-all-blank-all", content)
                .map(|_| ())
                .expect_err("blank"),
        ] {
            assert!(
                matches!(err, PassphraseError::NoLines { .. }),
                "expected NoLines, got {err:?}"
            );
            assert!(
                err.to_string().contains("oubliette-pass-all-blank"),
                "the message should name the file: {err}"
            );
        }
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
        // From a pipe or the terminal, an empty line; from a file, no line at all.
        assert!(matches!(
            one_line(b"\n".to_vec()).expect_err("should reject"),
            PassphraseError::Refused(Refusal::Empty)
        ));
        assert!(matches!(
            one_line(b"\r\n".to_vec()).expect_err("should reject"),
            PassphraseError::Refused(Refusal::Empty)
        ));
        assert!(matches!(
            via_file("oubliette-pass-empty", b"\n").expect_err("should reject"),
            PassphraseError::NoLines { .. }
        ));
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
            PassphraseError::NoLines { .. }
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
    fn the_rule_refuses_what_the_boot_prompt_cannot_deliver_and_names_it() {
        // Each refusal names the byte class, and the first offending byte decides.
        for (bytes, want) in [
            (&b""[..], Refusal::Empty),
            (b"pa\nss", Refusal::LineFeed),
            (b"pa\rss", Refusal::CarriageReturn),
            (b"secret\r", Refusal::CarriageReturn),
            (b"a\tb", Refusal::Control(b'\t')),
            (b"a\x01b", Refusal::Control(0x01)),
            (b"a\x7fb", Refusal::Control(0x7f)),
            (b"a\x01b\n", Refusal::Control(0x01)),
            ("caf\u{e9}".as_bytes(), Refusal::NonAscii),
            (b"a\xffb", Refusal::NonAscii),
            ("\u{1F600} face".as_bytes(), Refusal::NonAscii),
        ] {
            assert_eq!(check(bytes), Err(want), "{bytes:?}");
        }
        let said = |r: Refusal| r.to_string();
        assert!(said(Refusal::NonAscii).contains("outside ASCII"));
        assert!(said(Refusal::NonAscii).contains("US layout"));
        assert!(said(Refusal::NonAscii).contains("letters, digits, space and ASCII punctuation"));
        assert!(said(Refusal::LineFeed).contains("line break"));
        assert!(said(Refusal::CarriageReturn).contains("carriage return"));
        assert!(said(Refusal::Control(b'\t')).contains("a tab"));
        assert!(said(Refusal::Control(0x01)).contains("control character (byte 0x01)"));
        assert_eq!(said(Refusal::Empty), "is empty");
    }

    #[test]
    fn an_ordinary_passphrase_passes_the_rule_unchanged() {
        // Spaces, every printable ASCII character, a hash and quotes: all typeable at
        // the prompt, all kept byte for byte.
        let every_printable: Vec<u8> = (0x20..=0x7Eu8).collect();
        assert_eq!(check(&every_printable), Ok(()));
        let content = b"correct horse battery staple! #$%^&*()_+-=[]{};':\",./<>?~`|\\ \n";
        let want = &content[..content.len() - 1];
        assert_eq!(check(want), Ok(()));
        assert_eq!(
            via_read_all("oubliette-pass-ordinary", content).expect("accepted"),
            vec![want.to_vec()]
        );
        assert_eq!(
            via_file("oubliette-pass-ordinary-one", content).expect("accepted"),
            want
        );
    }

    #[test]
    fn a_character_outside_ascii_is_refused_where_the_passphrase_is_chosen_with_the_keymap_reason()
    {
        // "caf\u{e9}" is two bytes of UTF-8 for the last letter, and a key the US keymap
        // has not got. Chosen: refused, with the reason. Presented to an existing
        // container: taken as given, as with the control characters.
        let err = via_read_all("oubliette-pass-accent", "fine\ncaf\u{e9}\n".as_bytes())
            .map(|_| ())
            .expect_err("provisioning must refuse a character outside ASCII");
        assert!(
            matches!(
                err,
                PassphraseError::RefusedLine {
                    line: 2,
                    why: Refusal::NonAscii,
                    ..
                }
            ),
            "{err:?}"
        );
        let said = err.to_string();
        assert!(
            said.contains("line 2: the passphrase contains a character outside ASCII"),
            "{said}"
        );
        assert!(
            said.contains("keymap"),
            "the message should say why: {said}"
        );
        assert!(
            !said.contains("caf"),
            "the message should not echo the passphrase: {said}"
        );

        let p = std::env::temp_dir().join("oubliette-pass-accent-confirm");
        std::fs::write(&p, "na\u{ef}ve\n".as_bytes()).expect("write");
        assert!(matches!(
            read_confirmed(&Source::File(p.clone()), "x")
                .expect_err("choosing such a passphrase must be refused"),
            PassphraseError::Refused(Refusal::NonAscii)
        ));
        assert_eq!(
            read(&Source::File(p.clone(),), "x")
                .expect("the opener takes the bytes as given")
                .as_slice(),
            "na\u{ef}ve".as_bytes()
        );
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn a_windows_file_converted_twice_is_refused_naming_the_carriage_return() {
        // "secret\r\r\n": one CR is the line ending, the other is left over, and a
        // stick sealed with it could never be opened at the boot prompt. Refused where
        // the passphrase is chosen, with the line and the byte class named.
        let err = via_read_all("oubliette-pass-crcrlf", b"secret\r\r\n")
            .map(|_| ())
            .expect_err("a leftover carriage return must be refused by provisioning");
        assert!(
            matches!(
                err,
                PassphraseError::RefusedLine {
                    line: 1,
                    why: Refusal::CarriageReturn,
                    ..
                }
            ),
            "{err:?}"
        );
        let said = err.to_string();
        assert!(said.contains("oubliette-pass-crcrlf, line 1"), "{said}");
        assert!(said.contains("carriage return"), "{said}");
    }

    #[test]
    fn an_interior_control_character_is_refused_by_the_choosers_and_passed_by_the_opener() {
        // Chosen: refused, naming the line it is on -- counted as an editor counts,
        // blank lines included -- and the byte. Presented to an existing container:
        // taken as given, because that container may have been sealed before the rule.
        let content = b"fine\n\nsec\rret\n";
        let err = via_read_all("oubliette-pass-interior-cr", content)
            .map(|_| ())
            .expect_err("provisioning must refuse an interior carriage return");
        assert!(
            matches!(
                err,
                PassphraseError::RefusedLine {
                    line: 3,
                    why: Refusal::CarriageReturn,
                    ..
                }
            ),
            "{err:?}"
        );

        let p = std::env::temp_dir().join("oubliette-pass-interior-cr-confirm");
        std::fs::write(&p, b"sec\x01ret\n").expect("write");
        let err = read_confirmed(&Source::File(p.clone()), "x")
            .expect_err("choosing a passphrase with a control character must be refused");
        assert!(
            matches!(err, PassphraseError::Refused(Refusal::Control(0x01))),
            "{err:?}"
        );
        assert!(
            err.to_string()
                .contains("the passphrase contains a control character (byte 0x01)"),
            "{err}"
        );
        // The opener takes the same file's bytes as they are.
        assert_eq!(
            read(&Source::File(p.clone()), "x")
                .expect("the opener takes the bytes as given")
                .as_slice(),
            b"sec\x01ret"
        );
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
