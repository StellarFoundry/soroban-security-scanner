//! Offline lifecycle commands for installed community rule packs.
//!
//! Installs are explicit, local, and bounded: only `pack.toml` and an optional
//! `pack.sig` are copied, and the lockfile is the validated registry index that
//! [`soroban_scan_core::pack::PackRegistry`] already understands. No network
//! access, keys, or executable pack code is involved.

use std::fs;
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use soroban_scan_core::pack::{
    sha256_checksum, PackManifest, PackRegistry, PackRegistryEntry, MAX_PACK_MANIFEST_BYTES,
};

use super::{CliError, CliResult, PackArgs, PackCommand, EXIT_SUCCESS};

/// Upper bound on installed packs, so the lockfile and listing stay bounded.
const MAX_INSTALLED_PACKS: usize = 256;
/// Detached signatures are capped like the verifier caps them.
const MAX_SIGNATURE_BYTES: usize = 16 * 1024;

static NEXT_TEMP: AtomicUsize = AtomicUsize::new(0);

pub(crate) fn run(args: PackArgs) -> CliResult<u8> {
    let dir = args.dir;
    match args.command {
        PackCommand::Install { source } => install(&dir, &source),
        PackCommand::List => list(&dir),
        PackCommand::Update { source } => update(&dir, &source),
        PackCommand::Uninstall { name, yes } => uninstall(&dir, &name, yes),
    }
}

fn install(dir: &Path, source: &Path) -> CliResult<u8> {
    let manifest_bytes = read_manifest_bytes(source)?;
    let manifest = parse_manifest(&manifest_bytes)?;
    let signature = read_source_signature(source)?;
    let name = manifest.pack.name.clone();
    let version = manifest.pack.version.clone();

    let mut entries = load_entries(dir)?;
    if entries.iter().any(|entry| entry.name == name) {
        return Err(CliError::Usage(format!(
            "pack `{name}` is already installed; use `pack update` instead"
        )));
    }
    if entries.len() >= MAX_INSTALLED_PACKS {
        return Err(CliError::Usage(format!(
            "cannot install more than {MAX_INSTALLED_PACKS} packs"
        )));
    }

    let target = pack_dir(dir, &name);
    if target.exists() {
        return Err(CliError::Usage(format!(
            "pack directory already exists: {}",
            target.display()
        )));
    }
    create_pack_dir(&target, &manifest_bytes, signature.as_deref()).inspect_err(|_| {
        let _ = fs::remove_dir_all(&target);
    })?;

    entries.push(PackRegistryEntry {
        name: name.clone(),
        version: version.clone(),
        checksum: sha256_checksum(&manifest_bytes),
        manifest: manifest_relative(&name),
    });
    if let Err(error) = write_index(dir, &entries) {
        let _ = fs::remove_dir_all(&target);
        return Err(error);
    }
    println!("installed {name} {version}");
    Ok(EXIT_SUCCESS)
}

fn list(dir: &Path) -> CliResult<u8> {
    let entries = load_entries(dir)?;
    if entries.is_empty() {
        println!("no rule packs installed in {}", dir.display());
        return Ok(EXIT_SUCCESS);
    }
    for entry in entries {
        println!(
            "{} {} {} {}",
            entry.name, entry.version, entry.checksum, entry.manifest
        );
    }
    Ok(EXIT_SUCCESS)
}

fn update(dir: &Path, source: &Path) -> CliResult<u8> {
    let manifest_bytes = read_manifest_bytes(source)?;
    let manifest = parse_manifest(&manifest_bytes)?;
    let signature = read_source_signature(source)?;
    let name = manifest.pack.name.clone();
    let version = manifest.pack.version.clone();

    let mut entries = load_entries(dir)?;
    let index = entries
        .iter()
        .position(|entry| entry.name == name)
        .ok_or_else(|| {
            CliError::Usage(format!(
                "pack `{name}` is not installed; use `pack install`"
            ))
        })?;

    let target = pack_dir(dir, &name);
    if !target.is_dir() {
        return Err(CliError::Runtime(format!(
            "installed pack directory is missing: {}",
            target.display()
        )));
    }

    let packs_root = dir.join("packs");
    let staging = temp_sibling(&packs_root, &format!(".{name}.stage"));
    if let Err(error) = create_pack_dir(&staging, &manifest_bytes, signature.as_deref()) {
        let _ = fs::remove_dir_all(&staging);
        return Err(error);
    }

    entries[index] = PackRegistryEntry {
        name: name.clone(),
        version: version.clone(),
        checksum: sha256_checksum(&manifest_bytes),
        manifest: manifest_relative(&name),
    };
    let backup = temp_sibling(&packs_root, &format!(".{name}.backup"));
    let swap = (|| -> CliResult<()> {
        fs::rename(&target, &backup).map_err(|error| io_error("replace", &target, error))?;
        if let Err(error) = fs::rename(&staging, &target) {
            let _ = fs::rename(&backup, &target);
            return Err(io_error("replace", &target, error));
        }
        if let Err(error) = write_index(dir, &entries) {
            let _ = fs::remove_dir_all(&target);
            let _ = fs::rename(&backup, &target);
            return Err(error);
        }
        Ok(())
    })();
    if swap.is_err() {
        let _ = fs::remove_dir_all(&staging);
    } else {
        let _ = fs::remove_dir_all(&backup);
    }
    swap?;
    println!("updated {name} {version}");
    Ok(EXIT_SUCCESS)
}

fn uninstall(dir: &Path, name: &str, yes: bool) -> CliResult<u8> {
    let mut entries = load_entries(dir)?;
    let index = entries
        .iter()
        .position(|entry| entry.name == name)
        .ok_or_else(|| CliError::Usage(format!("pack `{name}` is not installed")))?;

    if !yes && !confirm(&format!("remove rule pack `{name}`?"))? {
        println!("cancelled");
        return Ok(EXIT_SUCCESS);
    }

    let target = pack_dir(dir, name);
    // Delete only the layout this command creates. A hand-edited lockfile must
    // not turn uninstall into a recursive delete somewhere else.
    if entries[index].manifest != manifest_relative(name) {
        return Err(CliError::Usage(format!(
            "refusing to remove pack `{name}`: its manifest path is not the install layout"
        )));
    }

    entries.remove(index);
    write_index(dir, &entries)?;
    if target.exists() {
        fs::remove_dir_all(&target).map_err(|error| io_error("remove", &target, error))?;
    }
    println!("uninstalled {name}");
    Ok(EXIT_SUCCESS)
}

fn confirm(question: &str) -> CliResult<bool> {
    if !std::io::stdin().is_terminal() {
        return Err(CliError::Usage(
            "refusing to remove a pack without confirmation; pass --yes".to_string(),
        ));
    }
    eprint!("{question} [y/N] ");
    std::io::stderr()
        .flush()
        .map_err(|error| CliError::Runtime(format!("cannot write prompt: {error}")))?;
    let mut answer = String::new();
    std::io::stdin()
        .read_line(&mut answer)
        .map_err(|error| CliError::Runtime(format!("cannot read confirmation: {error}")))?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

fn read_manifest_bytes(source: &Path) -> CliResult<Vec<u8>> {
    let path = if source.is_dir() {
        source.join("pack.toml")
    } else {
        source.to_path_buf()
    };
    read_bounded(&path, MAX_PACK_MANIFEST_BYTES)
}

fn parse_manifest(bytes: &[u8]) -> CliResult<PackManifest> {
    let text = std::str::from_utf8(bytes)
        .map_err(|error| CliError::Usage(format!("pack manifest is not UTF-8: {error}")))?;
    PackManifest::parse_str(text).map_err(|error| CliError::Usage(error.to_string()))
}

fn create_pack_dir(target: &Path, manifest: &[u8], signature: Option<&[u8]>) -> CliResult<()> {
    fs::create_dir_all(target).map_err(|error| io_error("create", target, error))?;
    let manifest_path = target.join("pack.toml");
    fs::write(&manifest_path, manifest)
        .map_err(|error| io_error("write", &manifest_path, error))?;
    if let Some(bytes) = signature {
        let signature_path = target.join("pack.sig");
        fs::write(&signature_path, bytes)
            .map_err(|error| io_error("write", &signature_path, error))?;
    }
    Ok(())
}

fn read_source_signature(source: &Path) -> CliResult<Option<Vec<u8>>> {
    let source_dir = if source.is_dir() {
        source
    } else {
        source.parent().unwrap_or_else(|| Path::new("."))
    };
    let signature = source_dir.join("pack.sig");
    if !signature.is_file() {
        return Ok(None);
    }
    read_bounded(&signature, MAX_SIGNATURE_BYTES).map(Some)
}

fn load_entries(dir: &Path) -> CliResult<Vec<PackRegistryEntry>> {
    let index = dir.join("registry.toml");
    if !index.is_file() {
        return Ok(Vec::new());
    }
    let registry = PackRegistry::load(&index).map_err(|error| {
        CliError::Runtime(format!(
            "invalid pack lockfile {}: {error}",
            index.display()
        ))
    })?;
    Ok(registry.entries().into_iter().cloned().collect())
}

fn write_index(dir: &Path, entries: &[PackRegistryEntry]) -> CliResult<()> {
    let mut sorted = entries.to_vec();
    sorted.sort_by(|left, right| (&left.name, &left.version).cmp(&(&right.name, &right.version)));
    let mut text = String::from("schema_version = 1\n");
    if sorted.is_empty() {
        text.push_str("packs = []\n");
    }
    for entry in &sorted {
        text.push_str(&format!(
            "\n[[packs]]\nname = {:?}\nversion = {:?}\nchecksum = {:?}\nmanifest = {:?}\n",
            entry.name, entry.version, entry.checksum, entry.manifest
        ));
    }
    fs::create_dir_all(dir).map_err(|error| io_error("create", dir, error))?;
    let index = dir.join("registry.toml");
    let temp = temp_sibling(dir, ".registry.toml.tmp");
    let result = (|| -> CliResult<()> {
        fs::write(&temp, &text).map_err(|error| io_error("write", &temp, error))?;
        PackRegistry::load(&temp)
            .map_err(|error| CliError::Runtime(format!("cannot validate new lockfile: {error}")))?;
        replace_file(&temp, &index)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

fn temp_sibling(dir: &Path, label: &str) -> PathBuf {
    let id = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
    dir.join(format!("{label}-{}-{id}", std::process::id()))
}

#[cfg(not(windows))]
fn replace_file(from: &Path, to: &Path) -> CliResult<()> {
    fs::rename(from, to).map_err(|error| io_error("replace", to, error))
}

#[cfg(windows)]
fn replace_file(from: &Path, to: &Path) -> CliResult<()> {
    use std::os::windows::ffi::OsStrExt;

    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn MoveFileExW(existing: *const u16, new: *const u16, flags: u32) -> i32;
    }
    let from_wide: Vec<u16> = from.as_os_str().encode_wide().chain(Some(0)).collect();
    let to_wide: Vec<u16> = to.as_os_str().encode_wide().chain(Some(0)).collect();
    let moved = unsafe {
        MoveFileExW(
            from_wide.as_ptr(),
            to_wide.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if moved == 0 {
        return Err(io_error("replace", to, std::io::Error::last_os_error()));
    }
    Ok(())
}

fn pack_dir(dir: &Path, name: &str) -> PathBuf {
    dir.join("packs").join(name)
}

fn manifest_relative(name: &str) -> String {
    format!("packs/{name}/pack.toml")
}

fn read_bounded(path: &Path, limit: usize) -> CliResult<Vec<u8>> {
    let file = fs::File::open(path).map_err(|error| io_error("read", path, error))?;
    let mut bytes = Vec::new();
    file.take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| io_error("read", path, error))?;
    if bytes.len() > limit {
        return Err(CliError::Usage(format!(
            "{} exceeds the {limit}-byte limit",
            path.display()
        )));
    }
    Ok(bytes)
}

fn io_error(action: &str, path: &Path, error: std::io::Error) -> CliError {
    CliError::Runtime(format!("cannot {action} {}: {error}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_index_validation_failure_preserves_existing_lockfile() {
        let dir = std::env::temp_dir().join(format!(
            "soroban-pack-index-{}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        write_index(&dir, &[]).unwrap();
        let before = fs::read(dir.join("registry.toml")).unwrap();

        let invalid = vec![PackRegistryEntry {
            name: "ghost-pack".to_string(),
            version: "0.1.0".to_string(),
            checksum: format!("sha256:{}", "0".repeat(64)),
            manifest: "packs/ghost-pack/pack.toml".to_string(),
        }];
        let error = write_index(&dir, &invalid).unwrap_err();
        assert!(
            error.to_string().contains("cannot validate new lockfile"),
            "unexpected error: {error}"
        );
        assert_eq!(fs::read(dir.join("registry.toml")).unwrap(), before);
        assert!(PackRegistry::load(&dir.join("registry.toml")).is_ok());

        let leftovers: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name != "registry.toml")
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp files left behind: {leftovers:?}"
        );
        fs::remove_dir_all(&dir).unwrap();
    }
}
