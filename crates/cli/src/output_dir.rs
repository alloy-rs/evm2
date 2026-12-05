//! Safety checks for explicit compiler output directories.

use evm2_jit_runtime::eyre;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::{
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::Component,
};

#[cfg(target_os = "macos")]
use std::{
    ffi::CString,
    os::{
        fd::AsRawFd,
        unix::{ffi::OsStrExt, fs::OpenOptionsExt},
    },
};

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn acl_get_fd_np(fd: libc::c_int, kind: libc::c_int) -> *mut libc::c_void;
    fn acl_get_link_np(path: *const libc::c_char, kind: libc::c_int) -> *mut libc::c_void;
    fn acl_get_entry(
        acl: *mut libc::c_void,
        id: libc::c_int,
        entry: *mut *mut libc::c_void,
    ) -> libc::c_int;
    fn acl_get_tag_type(entry: *mut libc::c_void, tag: *mut libc::c_int) -> libc::c_int;
    fn acl_free(acl: *mut libc::c_void) -> libc::c_int;
}

#[cfg(unix)]
pub(crate) fn prepare_explicit_output(
    root: &Path,
    module_name: &str,
    bench_name: &str,
    aot: bool,
) -> eyre::Result<(PathBuf, Option<PathBuf>)> {
    let dump_name = module_name.replace(char::is_whitespace, "_");
    let mut components = Path::new(&dump_name).components();
    eyre::ensure!(
        matches!(components.next(), Some(Component::Normal(_))) && components.next().is_none(),
        "unsafe output name: {dump_name:?}"
    );
    let aot_name =
        if aot {
            Some(Path::new(bench_name).file_name().ok_or_else(|| {
                eyre::eyre!("invalid AOT output name for benchmark: {bench_name:?}")
            })?)
        } else {
            None
        };

    let root = prepare_output_dir(root)?;
    prepare_private_output_dir(&root.join(dump_name))?;
    let aot_dir = aot_name.map(|name| prepare_private_output_dir(&root.join(name))).transpose()?;
    Ok((root, aot_dir))
}

#[cfg(not(unix))]
pub(crate) fn prepare_explicit_output(
    _root: &Path,
    _module_name: &str,
    _bench_name: &str,
    _aot: bool,
) -> eyre::Result<(PathBuf, Option<PathBuf>)> {
    eyre::bail!("explicit --out-dir requires Unix directory permission checks")
}

#[cfg(unix)]
fn prepare_private_output_dir(path: &Path) -> eyre::Result<PathBuf> {
    let path = prepare_output_dir(path)?;
    let mode = std::fs::symlink_metadata(&path)?.mode();
    eyre::ensure!(
        mode & 0o022 == 0,
        "unsafe output directory {}: group or other users can write it",
        path.display()
    );
    Ok(path)
}

#[cfg(unix)]
fn prepare_output_dir(path: &Path) -> eyre::Result<PathBuf> {
    prepare_output_dir_with_depth(path, 0)
}

#[cfg(unix)]
fn prepare_output_dir_with_depth(path: &Path, depth: usize) -> eyre::Result<PathBuf> {
    eyre::ensure!(depth < 16, "too many output directory symlinks: {}", path.display());
    let path =
        if path.is_absolute() { path.to_path_buf() } else { std::env::current_dir()?.join(path) };
    let uid = unsafe { libc::geteuid() };
    let mut current = PathBuf::new();

    for component in path.components() {
        if !append_output_component(&mut current, component)? {
            continue;
        }

        let metadata = std::fs::symlink_metadata(&current)?;
        if metadata.file_type().is_symlink() {
            current = resolve_trusted_output_symlink(&current, &metadata, uid, depth)?;
            continue;
        }
        validate_output_directory(&current, &metadata, uid)?;
    }

    Ok(current)
}

#[cfg(unix)]
fn append_output_component(current: &mut PathBuf, component: Component<'_>) -> eyre::Result<bool> {
    match component {
        Component::ParentDir => {
            current.pop();
            return Ok(false);
        }
        Component::CurDir => return Ok(false),
        Component::RootDir => current.push(component.as_os_str()),
        Component::Normal(name) => {
            current.push(name);
            match std::fs::DirBuilder::new().mode(0o700).create(&current) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(err) => {
                    return Err(eyre::eyre!("could not create {}: {err}", current.display()));
                }
            }
        }
        Component::Prefix(_) => eyre::bail!("unsupported output directory: {}", current.display()),
    }
    Ok(true)
}

#[cfg(unix)]
fn resolve_trusted_output_symlink(
    path: &Path,
    metadata: &std::fs::Metadata,
    uid: u32,
    depth: usize,
) -> eyre::Result<PathBuf> {
    eyre::ensure!(
        metadata.uid() == uid || metadata.uid() == 0,
        "unsafe output directory {}: symlink is owned by another user",
        path.display()
    );
    #[cfg(target_os = "macos")]
    {
        let parent = path.parent().ok_or_else(|| eyre::eyre!("symlink has no parent"))?;
        let parent_mode = std::fs::symlink_metadata(parent)?.mode();
        eyre::ensure!(
            parent_mode & 0o022 == 0,
            "unsafe output directory {}: symlink in a writable parent",
            path.display()
        );
        let path_name = CString::new(path.as_os_str().as_bytes())?;
        ensure_no_allow_acl(unsafe { acl_get_link_np(path_name.as_ptr(), 0x100) }, path)?;
    }
    let link = std::fs::read_link(path)?;
    let target = if link.is_absolute() {
        link
    } else {
        path.parent()
            .ok_or_else(|| eyre::eyre!("symlink has no parent: {}", path.display()))?
            .join(link)
    };
    prepare_output_dir_with_depth(&target, depth + 1)
}

#[cfg(unix)]
fn validate_output_directory(
    path: &Path,
    metadata: &std::fs::Metadata,
    uid: u32,
) -> eyre::Result<()> {
    #[cfg(target_os = "macos")]
    let opened = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?;
    #[cfg(target_os = "macos")]
    let opened_metadata = opened.metadata()?;
    #[cfg(target_os = "macos")]
    eyre::ensure!(
        metadata.dev() == opened_metadata.dev() && metadata.ino() == opened_metadata.ino(),
        "output directory changed during validation: {}",
        path.display()
    );
    #[cfg(target_os = "macos")]
    let metadata = &opened_metadata;
    eyre::ensure!(metadata.file_type().is_dir(), "not an output directory: {}", path.display());
    eyre::ensure!(
        metadata.uid() == uid || metadata.uid() == 0,
        "unsafe output directory {}: owned by another user",
        path.display()
    );
    eyre::ensure!(
        metadata.mode() & 0o022 == 0 || metadata.mode() & 0o1000 != 0,
        "unsafe output directory {}: writable by another user without the sticky bit",
        path.display()
    );
    #[cfg(target_os = "macos")]
    ensure_no_allow_acl(unsafe { acl_get_fd_np(opened.as_raw_fd(), 0x100) }, path)?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn ensure_no_allow_acl(acl: *mut libc::c_void, path: &Path) -> eyre::Result<()> {
    if acl.is_null() {
        let err = std::io::Error::last_os_error();
        eyre::ensure!(
            err.raw_os_error() == Some(libc::ENOENT),
            "could not inspect output directory ACL {}: {err}",
            path.display()
        );
        return Ok(());
    }

    let result = (|| {
        let mut entry = std::ptr::null_mut();
        let mut id = 0;
        loop {
            match unsafe { acl_get_entry(acl, id, &mut entry) } {
                0 => {
                    let mut tag = 0;
                    eyre::ensure!(
                        unsafe { acl_get_tag_type(entry, &mut tag) } == 0,
                        "could not inspect output directory ACL {}",
                        path.display()
                    );
                    eyre::ensure!(
                        tag != 1,
                        "unsafe output directory {}: ACL grants access",
                        path.display()
                    );
                    id = -1;
                }
                -1 if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL) => break,
                _ => eyre::bail!("could not inspect output directory ACL {}", path.display()),
            }
        }
        Ok(())
    })();
    unsafe { acl_free(acl) };
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[cfg(unix)]
    #[test]
    fn explicit_output_prepares_safe_paths_and_reruns() {
        let root = output_test_root("safe");
        let (_, aot_dir) =
            prepare_explicit_output(&root, "custom", "/tmp/../input.evm", true).unwrap();
        assert_eq!(aot_dir.unwrap(), root.join("input.evm"));
        assert!(root.join("custom").is_dir());
        assert!(root.join("input.evm").is_dir());
        prepare_explicit_output(&root, "custom", "../input.evm", true).unwrap();
        std::fs::create_dir(root.join("inner")).unwrap();
        let (resolved, _) =
            prepare_explicit_output(&root.join("inner/../artifacts"), "custom", "0x00", true)
                .unwrap();
        assert_eq!(resolved, root.join("artifacts"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn explicit_output_resolves_user_owned_symlinks() {
        let root = output_test_root("links");
        let output = root.join("output");
        std::fs::create_dir(&output).unwrap();
        symlink(&output, root.join("root-link")).unwrap();
        let (resolved, _) =
            prepare_explicit_output(&root.join("root-link"), "custom", "0x00", false).unwrap();
        assert_eq!(resolved, output);

        let target = output.join("target");
        std::fs::create_dir(&target).unwrap();
        symlink(&target, output.join("0x00")).unwrap();
        let (_, aot_dir) = prepare_explicit_output(&output, "custom", "0x00", true).unwrap();
        assert_eq!(aot_dir.unwrap(), target);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn explicit_output_rejects_writable_ancestor_and_final_parent() {
        let root = output_test_root("writable");
        let writable = root.join("writable");
        std::fs::create_dir(&writable).unwrap();
        std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(prepare_explicit_output(&writable, "custom", "0x00", true).is_err());
        assert!(!writable.join("custom").exists());

        let sticky = root.join("sticky");
        std::fs::create_dir(&sticky).unwrap();
        std::fs::set_permissions(&sticky, std::fs::Permissions::from_mode(0o1777)).unwrap();
        let child = sticky.join("0x00");
        std::fs::create_dir(&child).unwrap();
        std::fs::set_permissions(&child, std::fs::Permissions::from_mode(0o1777)).unwrap();
        assert!(prepare_explicit_output(&sticky, "custom", "0x00", true).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn explicit_output_checks_acl_grants() {
        let root = output_test_root("acl");
        let deny = std::process::Command::new("chmod")
            .args(["+a", "everyone deny delete"])
            .arg(&root)
            .status()
            .unwrap();
        assert!(deny.success());
        prepare_explicit_output(&root, "custom", "0x00", true).unwrap();

        let allow = std::process::Command::new("chmod")
            .args(["+a", "everyone allow add_file,add_subdirectory,delete_child"])
            .arg(&root)
            .status()
            .unwrap();
        assert!(allow.success());
        assert!(prepare_explicit_output(&root, "custom", "0x00", true).is_err());
        assert!(
            std::process::Command::new("chmod").arg("-N").arg(&root).status().unwrap().success()
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn explicit_output_rejects_symlink_acl_and_writable_parent() {
        let root = output_test_root("link-acl");
        let target = root.join("target");
        std::fs::create_dir(&target).unwrap();
        let link = root.join("link");
        symlink(&target, &link).unwrap();
        let allow = std::process::Command::new("chmod")
            .args(["-h", "+a", "everyone allow delete"])
            .arg(&link)
            .status()
            .unwrap();
        assert!(allow.success());
        let error = prepare_explicit_output(&link, "custom", "0x00", true).unwrap_err();
        assert!(error.to_string().contains("ACL grants access"));

        let sticky = root.join("sticky");
        std::fs::create_dir(&sticky).unwrap();
        std::fs::set_permissions(&sticky, std::fs::Permissions::from_mode(0o1777)).unwrap();
        symlink(&target, sticky.join("link")).unwrap();
        let error =
            prepare_explicit_output(&sticky.join("link"), "custom", "0x00", true).unwrap_err();
        assert!(error.to_string().contains("writable parent"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn explicit_output_resolves_system_symlink() {
        let root = output_test_root("system-link");
        if std::fs::symlink_metadata("/tmp").unwrap().file_type().is_symlink() {
            assert_eq!(prepare_output_dir(Path::new("/tmp")).unwrap(), Path::new("/private/tmp"));
        }
        if let Ok(relative) = root.strip_prefix("/private")
            && std::fs::symlink_metadata("/var").unwrap().file_type().is_symlink()
        {
            let alias = Path::new("/").join(relative);
            let (resolved, _) = prepare_explicit_output(&alias, "custom", "0x00", true).unwrap();
            assert_eq!(resolved, root);
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    fn output_test_root(name: &str) -> PathBuf {
        let temp = std::env::temp_dir().canonicalize().unwrap();
        let time =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let root = temp.join(format!("evm2-{name}-{}-{time}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        root
    }
}
