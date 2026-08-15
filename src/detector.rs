//! IDA process detection and open-binary discovery: filename and a human-readable
//! "reversing target" (an entry symbol name, or the binary name as fallback).

use crate::config;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use sysinfo::{ProcessesToUpdate, System};

/// A detected, currently-running IDA session.
#[derive(Debug, Clone)]
pub struct IdaSession {
    pub pid: u32,
    /// Name of the binary currently open, if one could be determined.
    pub binary_name: Option<String>,
    /// What to show as being reversed: the binary's `main`/`_start` symbol name if its
    /// symbol table has one, otherwise the binary name without extension, otherwise `"IDA"`.
    pub target: String,
    /// Unix timestamp (seconds) of when the IDA process started.
    pub start_time: u64,
}

/// Scans running processes for an active IDA instance and, if found, its open binary.
pub struct Detector {
    system: System,
}

impl Detector {
    pub fn new() -> Self {
        Self {
            system: System::new_all(),
        }
    }

    /// Re-scans processes and returns the first detected IDA session, if any.
    pub fn scan(&mut self) -> Option<IdaSession> {
        self.system.refresh_processes(ProcessesToUpdate::All, true);

        let candidate = self
            .system
            .processes()
            .values()
            .find(|process| is_ida_process_name(&process.name().to_string_lossy()))?;

        let pid = candidate.pid().as_u32();
        let start_time = candidate.start_time();
        let cmd = candidate.cmd().to_vec();
        let exe_path = candidate.exe().map(Path::to_path_buf);

        let (binary_name, target) = get_binary_info(pid, &cmd, exe_path.as_deref());

        Some(IdaSession {
            pid,
            binary_name,
            target,
            start_time,
        })
    }
}

impl Default for Detector {
    fn default() -> Self {
        Self::new()
    }
}

fn is_ida_process_name(name: &str) -> bool {
    let lower = name.to_lowercase();
    let stripped = lower.strip_suffix(".exe").unwrap_or(&lower);
    config::IDA_PROCESS_NAMES.contains(&stripped)
}

/// Finds the name and reversing target of the binary IDA currently has open.
///
/// Preferred: scan open file descriptors/handles for a regular file with a PE or ELF
/// header, giving both the full filename (with extension) and its target (a `main`/
/// `_start` symbol name, or the binary name without extension if the symbol table has
/// neither). Falls back to matching a known IDA database extension (`.i64`/`.id0`/`.idb`)
/// for the name only, when the original binary itself can't be located.
fn get_binary_info(pid: u32, cmd: &[OsString], ida_exe: Option<&Path>) -> (Option<String>, String) {
    let ida_dir = ida_exe.and_then(Path::parent);
    let candidates: Vec<PathBuf> = open_file_paths(pid, cmd)
        .into_iter()
        .filter(|path| !is_excluded(path, ida_dir))
        .collect();

    for path in &candidates {
        if let Some(symbol) = extract_symbol_name(path) {
            let name = path.file_name().map(|n| n.to_string_lossy().into_owned());
            let target = symbol.unwrap_or_else(|| {
                name.as_deref().map(binary_label).unwrap_or_else(|| "IDA".to_string())
            });
            return (name, target);
        }
    }

    for path in &candidates {
        if let Some(name) = db_basename(path) {
            return (Some(name.clone()), name);
        }
    }

    (None, "IDA".to_string())
}

/// Strips a binary's extension (e.g. `.exe`, `.sys`, `.dll`) for display, e.g.
/// `"ntoskrnl.exe"` -> `"ntoskrnl"`. Falls back to the full name if there's no extension.
fn binary_label(name: &str) -> String {
    Path::new(name)
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_else(|| name.to_string())
}

/// Excludes paths inside IDA's own install directory or common system library
/// directories, which would otherwise be misidentified as the analyzed binary.
fn is_excluded(path: &Path, ida_dir: Option<&Path>) -> bool {
    const SYSTEM_LIB_DIRS: &[&str] = &["/usr/lib", "/usr/lib64", "/lib", "/lib64"];

    if let Some(dir) = ida_dir
        && path.starts_with(dir)
    {
        return true;
    }
    SYSTEM_LIB_DIRS.iter().any(|prefix| path.starts_with(prefix))
}

/// Collects candidate open-file paths from the most reliable source available on this
/// platform, falling back to the process command line.
fn open_file_paths(pid: u32, cmd: &[OsString]) -> Vec<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        let paths = linux_fd_paths(pid);
        if !paths.is_empty() {
            return paths;
        }
    }

    #[cfg(target_os = "macos")]
    {
        let paths = macos_lsof_paths(pid);
        if !paths.is_empty() {
            return paths;
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let _ = pid;

    cmd.iter()
        .filter(|arg| !arg.to_string_lossy().starts_with('-'))
        .map(PathBuf::from)
        .collect()
}

#[cfg(target_os = "linux")]
fn linux_fd_paths(pid: u32) -> Vec<PathBuf> {
    let fd_dir = format!("/proc/{pid}/fd");
    let Ok(entries) = std::fs::read_dir(fd_dir) else {
        return Vec::new();
    };

    entries
        .flatten()
        .filter_map(|entry| std::fs::read_link(entry.path()).ok())
        .filter(|target| target.is_absolute())
        .collect()
}

#[cfg(target_os = "macos")]
fn macos_lsof_paths(pid: u32) -> Vec<PathBuf> {
    let Ok(output) = std::process::Command::new("lsof")
        .arg("-p")
        .arg(pid.to_string())
        .output()
    else {
        return Vec::new();
    };

    if !output.status.success() {
        return Vec::new();
    }

    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| line.split_whitespace().last())
        .map(PathBuf::from)
        .collect()
}

/// Extracts a database basename from `path` if its extension matches a known IDA
/// database extension (`.i64`, `.id0`, `.idb`).
fn db_basename(path: &Path) -> Option<String> {
    let ext = path.extension()?.to_string_lossy().to_lowercase();
    if !config::DB_FILE_EXTENSIONS.contains(&ext.as_str()) {
        return None;
    }
    Some(path.file_stem()?.to_string_lossy().into_owned())
}

/// Symbol names checked, in order, when looking for an entry-like symbol to display.
const WANTED_SYMBOLS: &[&str] = &["main", "_start"];

/// Reads `path` and, if it's a recognized PE or ELF binary, looks for a `main` or
/// `_start` symbol in its symbol table.
///
/// Returns `None` if `path` isn't a PE/ELF binary at all (wrong candidate file — the
/// caller should keep looking). Returns `Some(None)` if it is one but has no matching
/// symbol (e.g. stripped), in which case the caller falls back to the binary's name.
fn extract_symbol_name(path: &Path) -> Option<Option<String>> {
    let bytes = std::fs::read(path).ok()?;
    match goblin::Object::parse(&bytes).ok()? {
        goblin::Object::Elf(elf) => Some(elf_symbol_name(&elf)),
        goblin::Object::PE(pe) => Some(pe_symbol_name(&pe)),
        _ => None,
    }
}

fn elf_symbol_name(elf: &goblin::elf::Elf) -> Option<String> {
    WANTED_SYMBOLS.iter().find_map(|&wanted| {
        find_in_symtab(&elf.syms, &elf.strtab, wanted)
            .or_else(|| find_in_symtab(&elf.dynsyms, &elf.dynstrtab, wanted))
    })
}

fn find_in_symtab(symtab: &goblin::elf::Symtab, strtab: &goblin::strtab::Strtab, wanted: &str) -> Option<String> {
    symtab.iter().find_map(|sym| {
        let name = strtab.get_at(sym.st_name)?;
        (name == wanted).then(|| name.to_string())
    })
}

fn pe_symbol_name(pe: &goblin::pe::PE) -> Option<String> {
    WANTED_SYMBOLS.iter().find_map(|&wanted| {
        pe.exports
            .iter()
            .find_map(|export| (export.name? == wanted).then(|| wanted.to_string()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ida_process_names_match_case_insensitively_and_strip_exe() {
        assert!(is_ida_process_name("ida64"));
        assert!(is_ida_process_name("IDA64.exe"));
        assert!(is_ida_process_name("idafree"));
        assert!(!is_ida_process_name("firefox"));
    }

    #[test]
    fn db_basename_extracted_for_known_extensions() {
        assert_eq!(
            db_basename(Path::new("/tmp/ntoskrnl.i64")),
            Some("ntoskrnl".to_string())
        );
        assert_eq!(
            db_basename(Path::new("/tmp/sample.idb")),
            Some("sample".to_string())
        );
        assert_eq!(db_basename(Path::new("/tmp/readme.txt")), None);
    }

    #[test]
    fn system_lib_dirs_are_excluded() {
        assert!(is_excluded(Path::new("/usr/lib/x86_64-linux-gnu/libc.so.6"), None));
        assert!(!is_excluded(Path::new("/home/user/samples/ntoskrnl.exe"), None));
    }
}
