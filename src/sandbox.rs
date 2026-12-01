//! HTTP 与 TFTP 共享的严格路径沙箱。
//! @author kongweiguang
//!
//! 统一封装根目录校验、虚拟相对路径归一化、逐段无符号链接/无重解析点遍历以及
//! TFTP 写入的隔离临时文件与原子无覆盖提交，确保读路径与写路径共享同一套安全边界。

use std::{
    fs::{self, File, OpenOptions},
    io,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use crate::{
    config::SANDBOX_TEMP_PREFIX,
    error::{AppError, AppResult, ErrorKind},
    l10n::Key,
};

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(1);

/// 检查给定路径元信息是否为符号链接或 Windows 重解析点（junction/mount point）。
///
/// 在 Windows 上，`std::fs::Metadata::file_type().is_symlink()` 不一定涵盖所有重解析点
/// （如 NTFS 目录联接），因此额外检查 `FILE_ATTRIBUTE_REPARSE_POINT` 位。
pub fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

/// 校验并规范化服务根目录。
///
/// 拒绝空路径、不存在路径、非目录、以及根目录自身为符号链接/重解析点的情况。
pub fn verify_root_dir(raw: &Path) -> AppResult<PathBuf> {
    if raw.as_os_str().is_empty() {
        return Err(AppError::new(ErrorKind::Input, Key::ErrorRootMissing));
    }
    let meta = fs::symlink_metadata(raw)
        .map_err(|_| AppError::new(ErrorKind::PathRejected, Key::ErrorRootRejected))?;
    if is_symlink_or_reparse(&meta) {
        return Err(AppError::new(
            ErrorKind::PathRejected,
            Key::ErrorRootRejected,
        ));
    }
    if !meta.is_dir() {
        return Err(AppError::new(ErrorKind::Input, Key::ErrorRootNotDirectory));
    }
    let canonical = fs::canonicalize(raw)
        .map_err(|_| AppError::new(ErrorKind::PathRejected, Key::ErrorRootRejected))?;
    let canon_meta = fs::symlink_metadata(&canonical)
        .map_err(|_| AppError::new(ErrorKind::PathRejected, Key::ErrorRootRejected))?;
    if !canon_meta.is_dir() || is_symlink_or_reparse(&canon_meta) {
        return Err(AppError::new(
            ErrorKind::PathRejected,
            Key::ErrorRootRejected,
        ));
    }
    Ok(canonical)
}

/// 计算系统用户默认根目录：优先可读的 `~/Downloads`，否则回退到用户主目录。
///
/// 用于在首次打开面板或草稿目录为空时自动预填，避免 HTTP/FTP/TFTP 启动按钮置灰；
/// 候选目录同样须通过 `verify_root_dir` 与可读性检查，绝不预填符号链接或不可访问目录。
pub fn default_root_dir() -> String {
    let home = std::env::var_os("USERPROFILE")
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("HOME").filter(|v| !v.is_empty()))
        .map(PathBuf::from);
    let Some(home) = home else {
        return String::new();
    };
    let downloads = home.join("Downloads");
    for candidate in [downloads, home] {
        if let Ok(canon) = verify_root_dir(&candidate)
            && fs::read_dir(&canon).is_ok()
        {
            return display_root_path(&canon);
        }
    }
    String::new()
}

/// 将规范化路径转换为面向用户的展示路径，仅去掉 Windows `\\?\` / `\\?\UNC\` 前缀。
pub fn display_root_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(stripped) = raw.strip_prefix(r"\\?\") {
        stripped.to_owned()
    } else {
        raw.into_owned()
    }
}

/// 严格归一化虚拟相对路径，拆分为合法路径段。
///
/// 安全约束：
/// - 拒绝空路径（若调用方需要允许根目录，可调用 `normalize_optional_rel_path`）；
/// - 拒绝绝对路径、反斜杠、控制字符、NUL、Windows 盘符（含 `:`）与 UNC 前缀；
/// - 拒绝 `.`、`..` 及任何以 `.` 开头的隐藏段（包括 `.git`、`.env` 与内部 TFTP 临时文件）。
pub fn normalize_rel_path(raw: &str) -> AppResult<Vec<String>> {
    let segments = normalize_optional_rel_path(raw)?;
    if segments.is_empty() {
        return Err(AppError::new(
            ErrorKind::PathRejected,
            Key::ErrorPathRejected,
        ));
    }
    Ok(segments)
}

/// 与 `normalize_rel_path` 规则相同，但允许空路径代表根目录（用于 HTTP `/` 目录索引）。
pub fn normalize_optional_rel_path(raw: &str) -> AppResult<Vec<String>> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(AppError::new(
            ErrorKind::PathRejected,
            Key::ErrorPathRejected,
        ));
    }
    if raw.chars().any(|ch| ch.is_control() || ch == '\\') {
        return Err(AppError::new(
            ErrorKind::PathRejected,
            Key::ErrorPathRejected,
        ));
    }
    let mut segments = Vec::new();
    for segment in raw.split('/') {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || segment.starts_with('.')
            || segment.contains(':')
        {
            return Err(AppError::new(
                ErrorKind::PathRejected,
                Key::ErrorPathRejected,
            ));
        }
        segments.push(segment.to_owned());
    }
    Ok(segments)
}

/// 路径解析结果分类，方便 HTTP 区分 403 拒绝与 404 不存在，TFTP 区分 Access Violation 与 Not Found。
#[derive(Debug)]
pub enum ResolveError {
    Forbidden,
    NotFound,
}

/// 从已验证的规范根目录逐段向下解析已存在的目标路径。
///
/// 每一段都调用 `symlink_metadata`，发现符号链接或重解析点立即拒绝；到达终点后再做
/// `canonicalize` 并验证结果严格位于 `canonical_root` 之内，杜绝任何路径穿越。
pub fn resolve_existing_path(
    canonical_root: &Path,
    segments: &[String],
    allow_dir: bool,
) -> Result<PathBuf, ResolveError> {
    let mut current = canonical_root.to_path_buf();
    for (idx, seg) in segments.iter().enumerate() {
        current.push(seg);
        let meta = match fs::symlink_metadata(&current) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Err(ResolveError::NotFound);
            }
            Err(_) => return Err(ResolveError::Forbidden),
        };
        if is_symlink_or_reparse(&meta) {
            return Err(ResolveError::Forbidden);
        }
        let is_last = idx + 1 == segments.len();
        if !is_last && !meta.is_dir() {
            return Err(ResolveError::NotFound);
        }
        if is_last && meta.is_dir() && !allow_dir {
            return Err(ResolveError::Forbidden);
        }
        if is_last && !meta.is_dir() && !meta.is_file() {
            return Err(ResolveError::Forbidden);
        }
    }

    let canonical = fs::canonicalize(&current).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            ResolveError::NotFound
        } else {
            ResolveError::Forbidden
        }
    })?;
    if !canonical.starts_with(canonical_root) {
        return Err(ResolveError::Forbidden);
    }
    Ok(canonical)
}

/// TFTP 写入阶段的隔离临时文件守卫；未显式 `commit` 时在 `Drop` 自动删除临时文件。
pub struct TempWriteGuard {
    temp_path: PathBuf,
    target_path: PathBuf,
    committed: bool,
}

/// TFTP 写入目标准备失败的细分错误，便于映射 RFC 1350 标准错误码。
#[derive(Debug)]
pub enum WritePrepareError {
    AlreadyExists,
    Forbidden,
    ParentMissing,
    Io(io::Error),
}

impl TempWriteGuard {
    /// 在已验证根目录内准备写入目标，并在同目录创建一个以 `.` 开头的隐藏临时文件。
    ///
    /// 约束：
    /// - 全部父目录必须已存在且不是符号链接/重解析点；
    /// - 目标文件若已存在则立即返回 `AlreadyExists`，绝不覆盖；
    /// - 临时文件使用 `create_new(true)` 创建，前缀 `.` 保证不会被任何读服务暴露。
    pub fn prepare(
        canonical_root: &Path,
        raw_rel_path: &str,
    ) -> Result<(Self, File), WritePrepareError> {
        let segments =
            normalize_rel_path(raw_rel_path).map_err(|_| WritePrepareError::Forbidden)?;
        let (file_name, parent_segments) =
            segments.split_last().ok_or(WritePrepareError::Forbidden)?;

        let parent_dir = if parent_segments.is_empty() {
            canonical_root.to_path_buf()
        } else {
            resolve_existing_path(canonical_root, parent_segments, true).map_err(
                |err| match err {
                    ResolveError::NotFound => WritePrepareError::ParentMissing,
                    ResolveError::Forbidden => WritePrepareError::Forbidden,
                },
            )?
        };

        let target_path = parent_dir.join(file_name);
        match fs::symlink_metadata(&target_path) {
            Ok(_) => return Err(WritePrepareError::AlreadyExists),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(WritePrepareError::Forbidden),
        }

        // 在同一目录内循环分配唯一隐藏临时名，防止并发同名写入互相踩踏。
        let pid = std::process::id();
        for _ in 0..32 {
            let seq = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
            let temp_name = format!("{SANDBOX_TEMP_PREFIX}{pid}-{seq}.part");
            let temp_path = parent_dir.join(temp_name);
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temp_path)
            {
                Ok(file) => {
                    return Ok((
                        Self {
                            temp_path,
                            target_path,
                            committed: false,
                        },
                        file,
                    ));
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(WritePrepareError::Io(err)),
            }
        }
        Err(WritePrepareError::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "failed to allocate unique temp file",
        )))
    }

    /// 原子无覆盖提交：使用同目录 `hard_link` + 删除临时文件实现跨平台 no-clobber。
    ///
    /// 若提交瞬间目标文件已被其他并发传输创建，`hard_link` 会以 `AlreadyExists` 失败，
    /// 绝不覆盖既有文件；未提交的临时文件会由 `Drop` 自动清理。
    pub fn commit(mut self) -> Result<PathBuf, WritePrepareError> {
        // 先二次确认父目录仍位于沙箱内且未被替换。
        if let Some(parent) = self.target_path.parent()
            && let Ok(meta) = fs::symlink_metadata(parent)
            && is_symlink_or_reparse(&meta)
        {
            return Err(WritePrepareError::Forbidden);
        }
        match fs::hard_link(&self.temp_path, &self.target_path) {
            Ok(()) => {
                let _ = fs::remove_file(&self.temp_path);
                self.committed = true;
                Ok(self.target_path.clone())
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                Err(WritePrepareError::AlreadyExists)
            }
            Err(err) => Err(WritePrepareError::Io(err)),
        }
    }

    /// 返回临时文件路径（主要用于诊断与测试校验）。
    pub fn temp_path(&self) -> &Path {
        &self.temp_path
    }
}

impl Drop for TempWriteGuard {
    /// 任何错误、取消或超时导致提前离开作用域时，强制清理未提交的临时文件。
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.temp_path);
        }
    }
}
