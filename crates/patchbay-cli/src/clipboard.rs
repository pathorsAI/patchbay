//! The clipboard leg of `pb key copy`.
//!
//! Two properties `pbcopy` cannot give a secret:
//!
//! - **Concealed.** The item carries `org.nspasteboard.ConcealedType`, the
//!   marker clipboard managers (Raycast's history, Maccy, Paste, Alfred) agree
//!   means "do not record this". Without it every copy lands in a history
//!   database in plain text, indefinitely.
//! - **Cleared.** With a delay, a detached `pb` waits it out and empties the
//!   clipboard — but only if the clipboard still holds what we put there. The
//!   pasteboard's change count tells us that without the waiting process ever
//!   seeing the value: it is handed a number, not the secret.

use anyhow::Result;

/// The nspasteboard.org marker for "confidential, do not record".
#[cfg(target_os = "macos")]
const CONCEALED_TYPE: &str = "org.nspasteboard.ConcealedType";

/// Put `secret` on the general pasteboard, marked concealed. Returns the
/// pasteboard's change count after the write, the token [`clear_if_unchanged`]
/// needs later.
#[cfg(target_os = "macos")]
pub fn write_concealed(secret: &str) -> Result<isize> {
    use objc2_app_kit::{NSPasteboard, NSPasteboardTypeString};
    use objc2_foundation::{NSArray, NSString};

    let pasteboard = NSPasteboard::generalPasteboard();
    let concealed = NSString::from_str(CONCEALED_TYPE);
    // SAFETY: an AppKit-provided constant, initialised before main.
    let string_type = unsafe { NSPasteboardTypeString };
    let types = NSArray::from_slice(&[string_type, &*concealed]);

    pasteboard.clearContents();
    // SAFETY: `types` is an array of pasteboard type strings and no owner is
    // passed, so nothing will be asked to provide data lazily.
    unsafe { pasteboard.declareTypes_owner(&types, None) };
    let wrote = pasteboard.setString_forType(&NSString::from_str(secret), string_type);
    if !wrote {
        anyhow::bail!("the pasteboard refused the value");
    }
    // The marker only has to be present; its payload is never read.
    pasteboard.setString_forType(&NSString::from_str(""), &concealed);
    Ok(pasteboard.changeCount())
}

/// Empty the pasteboard if nothing has been copied since `change_count`.
/// Returns whether it cleared.
#[cfg(target_os = "macos")]
pub fn clear_if_unchanged(change_count: isize) -> bool {
    use objc2_app_kit::NSPasteboard;

    let pasteboard = NSPasteboard::generalPasteboard();
    if pasteboard.changeCount() != change_count {
        return false;
    }
    pasteboard.clearContents();
    true
}

#[cfg(not(target_os = "macos"))]
pub fn write_concealed(_secret: &str) -> Result<isize> {
    anyhow::bail!("`pb key copy` is only implemented on macOS")
}

#[cfg(not(target_os = "macos"))]
pub fn clear_if_unchanged(_change_count: isize) -> bool {
    false
}

/// Start a detached `pb` that clears the clipboard after `secs`, unless
/// something else was copied in between.
///
/// Detached in every sense a caller could trip over: its own process group so
/// a launcher killing ours (Raycast does, on close) leaves it alone, and no
/// inherited stdio so a caller reading our output to EOF is not held open for
/// the whole delay.
pub fn schedule_clear(change_count: isize, secs: u64) -> Result<()> {
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    let exe = std::env::current_exe()?;
    Command::new(exe)
        .args([
            "key",
            "clear-clipboard",
            "--change-count",
            &change_count.to_string(),
            "--after",
            &secs.to_string(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()?;
    Ok(())
}
