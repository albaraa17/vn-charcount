use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

use walkdir::WalkDir;

/// Normalize a filesystem path cleanly without introducing Windows `\\?\` UNC prefixes.
pub fn normalize_path(path: &Path) -> PathBuf {
    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

/// Simple fnmatch-style glob matcher (`*` and `?`) matching across `/`.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    let first = needle[0];
    let limit = haystack.len() - needle.len() + 1;
    let mut i = 0;
    while i < limit {
        if haystack[i] == first && &haystack[i..i + needle.len()] == needle {
            return true;
        }
        i += 1;
    }
    false
}

/// Cached directory index and bounded PE binary marker scanner for a VN directory.
pub struct ScanContext {
    pub root: PathBuf,
    pub rel_files: Vec<String>,
    pub lower_to_rel: HashMap<String, String>,
    pub by_name: HashMap<String, Vec<String>>,
    pub by_ext: HashMap<String, Vec<String>>,
    pub top_dirs: HashSet<String>,
    pub exe_files: Vec<String>,
    magic_cache: Mutex<HashMap<(String, usize), Vec<u8>>>,
    pe_cache: Mutex<HashMap<Vec<u8>, bool>>,
}

impl ScanContext {
    pub fn new(root: &Path) -> Self {
        let root_norm = normalize_path(root);
        let mut rel_files = Vec::new();
        let mut lower_to_rel = HashMap::new();
        let mut by_name: HashMap<String, Vec<String>> = HashMap::new();
        let mut by_ext: HashMap<String, Vec<String>> = HashMap::new();
        let mut top_dirs = HashSet::new();
        let mut exe_files = Vec::new();

        if root_norm.is_dir() {
            let walker = WalkDir::new(&root_norm)
                .sort_by_file_name()
                .into_iter()
                .filter_entry(|e| {
                    if e.depth() > 0 && e.file_type().is_dir() {
                        let name = e.file_name().to_string_lossy();
                        return name != ".git" && name != "__pycache__";
                    }
                    true
                });

            for entry in walker.flatten() {
                if entry.depth() == 0 {
                    continue;
                }
                if entry.file_type().is_dir() {
                    if entry.depth() == 1 {
                        top_dirs.insert(entry.file_name().to_string_lossy().to_ascii_lowercase());
                    }
                    continue;
                }
                if !entry.file_type().is_file() {
                    continue;
                }
                let Ok(rel_path) = entry.path().strip_prefix(&root_norm) else {
                    continue;
                };
                let rel = rel_path.to_string_lossy().replace('\\', "/");
                let fname = entry.file_name().to_string_lossy();
                let low_rel = rel.to_ascii_lowercase();
                let low_name = fname.to_ascii_lowercase();

                if let Some(dot) = low_name.rfind('.') {
                    if dot > 0 || low_name.len() > 1 {
                        let suffix = &low_name[dot..];
                        by_ext.entry(suffix.to_string()).or_default().push(rel.clone());
                        if suffix == ".exe" || suffix == ".dll" {
                            exe_files.push(rel.clone());
                        }
                    }
                }

                rel_files.push(rel.clone());
                lower_to_rel.insert(low_rel, rel.clone());
                by_name.entry(low_name).or_default().push(rel);
            }
        }

        Self {
            root: root_norm,
            rel_files,
            lower_to_rel,
            by_name,
            by_ext,
            top_dirs,
            exe_files,
            magic_cache: Mutex::new(HashMap::new()),
            pe_cache: Mutex::new(HashMap::new()),
        }
    }

    pub fn path_for(&self, rel_path: &str) -> PathBuf {
        let norm = rel_path.replace('\\', "/");
        let actual = self
            .lower_to_rel
            .get(&norm.to_ascii_lowercase())
            .map(|s| s.as_str())
            .unwrap_or(&norm);
        self.root.join(actual)
    }

    pub fn has_file(&self, rel_path: &str) -> bool {
        let low = rel_path.replace('\\', "/").to_ascii_lowercase();
        self.lower_to_rel.contains_key(&low)
    }

    pub fn has_name(&self, filename: &str) -> bool {
        self.by_name.contains_key(&filename.to_ascii_lowercase())
    }

    pub fn find_by_name(&self, filename: &str) -> Vec<PathBuf> {
        self.by_name
            .get(&filename.to_ascii_lowercase())
            .map(|rels| rels.iter().map(|r| self.root.join(r)).collect())
            .unwrap_or_default()
    }

    pub fn find_by_ext(&self, ext: &str) -> Vec<PathBuf> {
        let low = ext.to_ascii_lowercase();
        let key = if low.starts_with('.') {
            low
        } else {
            format!(".{low}")
        };
        self.by_ext
            .get(&key)
            .map(|rels| rels.iter().map(|r| self.root.join(r)).collect())
            .unwrap_or_default()
    }

    pub fn glob_rel(&self, pattern: &str) -> Vec<PathBuf> {
        let low_pat = pattern.replace('\\', "/").to_ascii_lowercase();
        self.rel_files
            .iter()
            .filter(|rel| glob_match(&low_pat, &rel.to_ascii_lowercase()))
            .map(|rel| self.root.join(rel))
            .collect()
    }

    pub fn peek_magic(&self, path: &Path, size: usize) -> Vec<u8> {
        let norm = normalize_path(path);
        let rel = norm
            .strip_prefix(&self.root)
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|_| norm.to_string_lossy().into_owned());
        let key = (rel.to_ascii_lowercase(), size);

        if let Ok(cache) = self.magic_cache.lock() {
            if let Some(cached) = cache.get(&key) {
                return cached.clone();
            }
        }

        let mut buf = vec![0u8; size];
        let data = match File::open(path) {
            Ok(mut fh) => {
                let n = fh.read(&mut buf).unwrap_or(0);
                buf.truncate(n);
                buf
            }
            Err(_) => Vec::new(),
        };

        if let Ok(mut cache) = self.magic_cache.lock() {
            cache.insert(key, data.clone());
        }
        data
    }

    pub fn find_pe_markers(&self, patterns: &[&[u8]]) -> HashSet<Vec<u8>> {
        self.find_pe_markers_bounded(patterns, 4 * 1024 * 1024)
    }

    pub fn find_pe_markers_bounded(
        &self,
        patterns: &[&[u8]],
        max_bytes_per_file: usize,
    ) -> HashSet<Vec<u8>> {
        let mut found: HashSet<Vec<u8>> = HashSet::new();
        let mut remaining: Vec<Vec<u8>> = Vec::new();

        if let Ok(cache) = self.pe_cache.lock() {
            for &pat in patterns {
                if let Some(&hit) = cache.get(pat) {
                    if hit {
                        found.insert(pat.to_vec());
                    }
                } else {
                    remaining.push(pat.to_vec());
                }
            }
        } else {
            remaining.extend(patterns.iter().map(|p| p.to_vec()));
        }

        if remaining.is_empty() || self.exe_files.is_empty() {
            return found;
        }

        let mut ordered = self.exe_files.clone();
        ordered.sort_by(|a, b| {
            let a_low = a.to_ascii_lowercase();
            let b_low = b.to_ascii_lowercase();
            let a_rank = usize::from(!a_low.ends_with(".exe"));
            let b_rank = usize::from(!b_low.ends_with(".exe"));
            a_rank.cmp(&b_rank).then_with(|| a_low.cmp(&b_low))
        });

        let chunk_size = 1024 * 1024;
        let max_pat_len = remaining.iter().map(|p| p.len()).max().unwrap_or(1);
        let overlap = max_pat_len.saturating_sub(1).max(64);
        let mut chunk = vec![0u8; chunk_size];

        for rel in ordered {
            if remaining.is_empty() {
                break;
            }
            let target = self.root.join(&rel);
            let Ok(mut fh) = File::open(&target) else {
                continue;
            };

            let mut bytes_read = 0usize;
            let mut tail: Vec<u8> = Vec::new();
            while bytes_read < max_bytes_per_file {
                let to_read = chunk_size.min(max_bytes_per_file - bytes_read);
                let n = match fh.read(&mut chunk[..to_read]) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                bytes_read += n;

                let mut buf = Vec::with_capacity(tail.len() + n);
                buf.extend_from_slice(&tail);
                buf.extend_from_slice(&chunk[..n]);

                let mut still_missing = Vec::new();
                for pat in remaining {
                    if contains_bytes(&buf, &pat) {
                        found.insert(pat.clone());
                        if let Ok(mut cache) = self.pe_cache.lock() {
                            cache.insert(pat, true);
                        }
                    } else {
                        still_missing.push(pat);
                    }
                }
                remaining = still_missing;
                if remaining.is_empty() {
                    break;
                }

                if buf.len() > overlap {
                    tail.clear();
                    tail.extend_from_slice(&buf[buf.len() - overlap..]);
                } else {
                    tail = buf;
                }
            }
        }

        if let Ok(mut cache) = self.pe_cache.lock() {
            for pat in remaining {
                cache.insert(pat, false);
            }
        }
        found
    }
}
