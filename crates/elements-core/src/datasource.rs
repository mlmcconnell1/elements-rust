//! Repository root discovery and deterministic source-tree traversal.

use std::{
    collections::BTreeSet,
    error::Error,
    ffi::{OsStr, OsString},
    fmt, fs, io,
    path::{Path, PathBuf},
};

/// Directory names omitted by the default repository walk.
pub const DEFAULT_IGNORE_DIRS: &[&str] = &[
    ".beads",
    ".git",
    ".idea",
    ".tox",
    ".venv",
    ".vscode",
    "__pycache__",
    "build",
    "dist",
    "node_modules",
    "target",
    "vendor",
];

#[derive(Debug)]
pub enum DatasourceError {
    CurrentDirectory(io::Error),
    NotFound { start: PathBuf },
    Filesystem { path: PathBuf, source: io::Error },
}

impl fmt::Display for DatasourceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CurrentDirectory(error) => {
                write!(formatter, "resolve current directory: {error}")
            }
            Self::NotFound { start } => write!(
                formatter,
                "no .git entry found in any parent of {}",
                start.display()
            ),
            Self::Filesystem { path, source } => {
                write!(formatter, "access {}: {source}", path.display())
            }
        }
    }
}

impl Error for DatasourceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::CurrentDirectory(error) | Self::Filesystem { source: error, .. } => Some(error),
            Self::NotFound { .. } => None,
        }
    }
}

/// Find the nearest ancestor containing a `.git` file or directory.
///
/// Existing directories are searched directly. Files and paths that do not yet
/// exist are searched from their parent, matching virtual dataset-path usage.
///
/// # Errors
///
/// Returns [`DatasourceError::NotFound`] when no ancestor has a `.git` entry,
/// or a filesystem error when the starting path or a marker cannot be inspected.
pub fn detect_repo_root(start: impl AsRef<Path>) -> Result<PathBuf, DatasourceError> {
    let start = start.as_ref();
    let absolute = if start.is_absolute() {
        start.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(DatasourceError::CurrentDirectory)?
            .join(start)
    };
    let mut directory = match fs::metadata(&absolute) {
        Ok(metadata) if metadata.is_dir() => absolute.clone(),
        Ok(_) => absolute.parent().unwrap_or(&absolute).to_path_buf(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            absolute.parent().unwrap_or(&absolute).to_path_buf()
        }
        Err(source) => {
            return Err(DatasourceError::Filesystem {
                path: absolute,
                source,
            });
        }
    };

    loop {
        let marker = directory.join(".git");
        match fs::symlink_metadata(&marker) {
            Ok(metadata) if !metadata.is_dir() => return Ok(directory),
            Ok(_) => {
                let mut entries =
                    fs::read_dir(&marker).map_err(|source| DatasourceError::Filesystem {
                        path: marker.clone(),
                        source,
                    })?;
                if entries
                    .next()
                    .transpose()
                    .map_err(|source| DatasourceError::Filesystem {
                        path: marker.clone(),
                        source,
                    })?
                    .is_some()
                {
                    return Ok(directory);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(DatasourceError::Filesystem {
                    path: marker,
                    source,
                });
            }
        }
        if !directory.pop() {
            return Err(DatasourceError::NotFound {
                start: start.to_path_buf(),
            });
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceFile {
    pub absolute_path: PathBuf,
    pub relative_path: PathBuf,
}

#[derive(Clone, Debug)]
pub struct Walker {
    ignored_directories: BTreeSet<OsString>,
    skip_generated: bool,
}

impl Default for Walker {
    fn default() -> Self {
        Self {
            ignored_directories: DEFAULT_IGNORE_DIRS.iter().map(OsString::from).collect(),
            skip_generated: true,
        }
    }
}

impl Walker {
    #[must_use]
    pub fn with_ignored_directories(names: impl IntoIterator<Item = impl Into<OsString>>) -> Self {
        Self {
            ignored_directories: names.into_iter().map(Into::into).collect(),
            skip_generated: true,
        }
    }

    #[must_use]
    pub const fn include_generated(mut self, include: bool) -> Self {
        self.skip_generated = !include;
        self
    }

    /// Return candidate files in stable repo-relative path order.
    ///
    /// Symbolic links are never followed or returned. This prevents traversal
    /// loops and keeps a walk confined to its requested repository root.
    ///
    /// # Errors
    ///
    /// Returns [`DatasourceError::Filesystem`] if the root cannot be resolved
    /// or any visited directory or candidate file cannot be read.
    pub fn walk(&self, root: impl AsRef<Path>) -> Result<Vec<SourceFile>, DatasourceError> {
        let root = root.as_ref();
        let root = fs::canonicalize(root).map_err(|source| DatasourceError::Filesystem {
            path: root.to_path_buf(),
            source,
        })?;
        let mut files = Vec::new();
        self.walk_directory(&root, &root, &mut files, &mut Vec::new(), false)?;
        files.sort_by(|left, right| left.relative_path.cmp(&right.relative_path));
        Ok(files)
    }

    fn walk_directory(
        &self,
        root: &Path,
        directory: &Path,
        files: &mut Vec<SourceFile>,
        rules: &mut Vec<ignore::gitignore::Gitignore>,
        skip_web: bool,
    ) -> Result<(), DatasourceError> {
        let ignore_path = directory.join(".gitignore");
        let local_rules = ignore_path
            .symlink_metadata()
            .is_ok_and(|meta| meta.is_file());
        if local_rules {
            // Only repository rules are reproducible across machines.
            rules.push(ignore::gitignore::Gitignore::new(ignore_path).0);
        }
        let entries = fs::read_dir(directory).map_err(|source| DatasourceError::Filesystem {
            path: directory.to_path_buf(),
            source,
        })?;
        let mut entries = entries.collect::<Result<Vec<_>, _>>().map_err(|source| {
            DatasourceError::Filesystem {
                path: directory.to_path_buf(),
                source,
            }
        })?;
        entries.sort_by_key(fs::DirEntry::file_name);

        for entry in entries {
            let path = entry.path();
            let name = entry.file_name();
            let file_type = entry
                .file_type()
                .map_err(|source| DatasourceError::Filesystem {
                    path: path.clone(),
                    source,
                })?;
            if file_type.is_symlink() || is_hidden(&name) {
                continue;
            }
            // Established language receipts explicitly account for ignored inputs.
            // A directory excluded by web selection can still contain those files.
            let web_ignored = skip_web
                || rules
                    .iter()
                    .rev()
                    .map(|rule| rule.matched(&path, file_type.is_dir()))
                    .find(|matched| !matched.is_none())
                    .is_some_and(|matched| matched.is_ignore());
            if file_type.is_dir() {
                if !self.ignored_directories.contains(&name) {
                    self.walk_directory(
                        root,
                        &path,
                        files,
                        rules,
                        web_ignored || name == "test-results",
                    )?;
                }
            } else if file_type.is_file()
                && (!web_ignored || crate::web::source_language(&path).is_none())
                && (!self.skip_generated || !is_generated(&path)?)
            {
                files.push(SourceFile {
                    relative_path: path
                        .strip_prefix(root)
                        .expect("walked path is below root")
                        .into(),
                    absolute_path: path,
                });
            }
        }
        if local_rules {
            rules.pop();
        }
        Ok(())
    }
}

fn is_hidden(name: &OsStr) -> bool {
    name.to_string_lossy().starts_with('.')
}

fn is_generated(path: &Path) -> Result<bool, DatasourceError> {
    if path
        .file_name()
        .is_some_and(|name| name.to_string_lossy().ends_with("_generated.go"))
    {
        return Ok(true);
    }
    let bytes = fs::read(path).map_err(|source| DatasourceError::Filesystem {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(bytes.split(|byte| *byte == b'\n').take(5).any(|line| {
        line.windows(b"DO NOT EDIT".len())
            .any(|window| window == b"DO NOT EDIT")
    }))
}

#[cfg(test)]
mod tests {
    use std::{fs, path::Path};

    use tempfile::TempDir;

    use super::{DatasourceError, Walker, detect_repo_root};

    fn write(path: &Path, contents: &str) {
        fs::create_dir_all(path.parent().expect("fixture parent")).expect("create fixture parent");
        fs::write(path, contents).expect("write fixture");
    }

    #[test]
    fn detects_root_from_directory_file_and_missing_dataset() {
        let temp = TempDir::new().expect("temp dir");
        fs::create_dir(temp.path().join(".git")).expect("git marker");
        fs::write(temp.path().join(".git/HEAD"), "ref: refs/heads/main\n").expect("git metadata");
        let source = temp.path().join("src/lib.rs");
        write(&source, "pub fn example() {}\n");

        for start in [
            &source,
            source.parent().expect("source parent"),
            &temp.path().join(".elements/out.jsonl"),
        ] {
            assert_eq!(detect_repo_root(start).expect("detect root"), temp.path());
        }
    }

    #[test]
    fn reports_missing_root_with_typed_error() {
        let temp = TempDir::new().expect("temp dir");
        assert!(matches!(
            detect_repo_root(temp.path()),
            Err(DatasourceError::NotFound { .. })
        ));
    }

    #[test]
    fn walk_is_sorted_and_applies_ignore_and_generated_rules() {
        let temp = TempDir::new().expect("temp dir");
        write(&temp.path().join("z.rs"), "fn z() {}\n");
        write(&temp.path().join("a/a.go"), "package a\n");
        write(
            &temp.path().join("a/marked.py"),
            "# DO NOT EDIT\nprint('x')\n",
        );
        write(&temp.path().join("a/code_generated.go"), "package a\n");
        write(&temp.path().join("vendor/dep.go"), "package dep\n");
        for directory in [".astro", ".wrangler", "test-results"] {
            write(
                &temp.path().join(directory).join("generated.js"),
                "const x = 1;\n",
            );
        }
        write(&temp.path().join(".hidden/file.rs"), "fn hidden() {}\n");
        write(&temp.path().join(".env"), "SECRET=no\n");

        let paths: Vec<_> = Walker::default()
            .walk(temp.path())
            .expect("walk")
            .into_iter()
            .map(|file| file.relative_path)
            .collect();
        assert_eq!(paths, [Path::new("a/a.go"), Path::new("z.rs")]);
    }

    #[test]
    fn nested_repository_rules_override_parent_patterns_only_in_their_subtree() {
        let temp = TempDir::new().expect("temp dir");
        write(
            &temp.path().join(".gitignore"),
            "*.js\n/cache/\nignored.go\n",
        );
        write(&temp.path().join("ignored.go"), "package state\n");
        write(&temp.path().join("cache/legacy.py"), "x = 1\n");
        write(&temp.path().join("src/.gitignore"), "!main.js\n");
        for path in ["cache/a.ts", "src/main.js", "src/other.js", "tests/main.js"] {
            write(&temp.path().join(path), "");
        }
        let files = Walker::default().walk(temp.path()).expect("walk");
        let paths: Vec<_> = files
            .iter()
            .map(|file| file.relative_path.as_path())
            .collect();
        assert_eq!(
            paths,
            [
                Path::new("cache/legacy.py"),
                Path::new("ignored.go"),
                Path::new("src/main.js")
            ]
        );
    }

    #[test]
    fn custom_ignores_and_generated_override_are_honored() {
        let temp = TempDir::new().expect("temp dir");
        write(
            &temp.path().join("vendor/dep.go"),
            "// DO NOT EDIT\npackage dep\n",
        );

        let files = Walker::with_ignored_directories(["other"])
            .include_generated(true)
            .walk(temp.path())
            .expect("walk");
        assert_eq!(files[0].relative_path, Path::new("vendor/dep.go"));
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_not_followed_or_returned() {
        use std::os::unix::fs::symlink;

        let temp = TempDir::new().expect("temp dir");
        write(&temp.path().join("real/source.rs"), "fn source() {}\n");
        symlink(temp.path().join("real"), temp.path().join("linked")).expect("directory link");
        symlink(
            temp.path().join("real/source.rs"),
            temp.path().join("source-link.rs"),
        )
        .expect("file link");

        let files = Walker::default().walk(temp.path()).expect("walk");
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].relative_path, Path::new("real/source.rs"));
    }
}
