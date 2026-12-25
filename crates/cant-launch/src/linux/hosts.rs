//! The cant's own hosts file, for TCP endpoints (design/NETWORK-ALLOWLIST.md §12): bound over
//! `/etc/hosts` in the cant's mount namespace, before Landlock and seccomp (a restricted process
//! may not change its mounts, and seccomp keeps the program from undoing them).

use std::io::Write as _;
use std::path::Path;

/// Binds a file holding `text` over `/etc/hosts`, read-only, entering a mount namespace first
/// unless `entered` (another step already did, [`super::readonly::lock`]). Only for the
/// allow-list child, which is privileged in its own user namespace. Changes the calling process
/// for good.
///
/// The file is written to a new file of its own in the temporary directory (created, never
/// opened if something is there), bound, and unlinked: the bind keeps it. A memfd can't be
/// bound: it lives on a mount outside the cant's namespace.
/// The message for a failed `what`.
fn failed<E: std::fmt::Display>(what: &str) -> impl FnOnce(E) -> String + '_ {
    move |e| format!("{what}: {e}")
}

pub fn bind(text: &str, entered: bool) -> Result<(), String> {
    use rustix::mount::{MountFlags, MountPropagationFlags, mount_bind, mount_change};
    use std::os::unix::fs::OpenOptionsExt as _;
    if !entered {
        #[allow(deprecated)] // single-threaded here, see netns::enter
        rustix::thread::unshare(rustix::thread::UnshareFlags::NEWNS)
            .map_err(failed("unshare(CLONE_NEWNS)"))?;
        mount_change(
            "/",
            MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
        )
        .map_err(failed("making / private"))?;
    }
    let target = Path::new("/etc/hosts");
    let source = std::env::temp_dir().join(format!("cant-hosts-{}", std::process::id()));
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o444)
        .open(&source)
        .and_then(|mut f| f.write_all(text.as_bytes()));
    let bound = written
        .map_err(failed("writing the hosts file"))
        .and_then(|()| mount_bind(&source, target).map_err(failed("binding it over /etc/hosts")))
        .and_then(|()| {
            // Read-only, keeping the flags a remount inside a user namespace may not drop.
            let kept = rustix::fs::statvfs(target)
                .map_err(failed("/etc/hosts"))?
                .f_flag;
            let flags = MountFlags::BIND | MountFlags::RDONLY | super::readonly::locked(kept);
            rustix::mount::mount_remount(target, flags, "")
                .map_err(failed("making /etc/hosts read-only"))
        });
    let _ = std::fs::remove_file(&source);
    bound
}
