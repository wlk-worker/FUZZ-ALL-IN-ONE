//! 原子写原语：`tmp -> fsync(file) -> rename -> fsync(dir)`。
//!
//! 所有落盘都必须经过这里，避免出现"半个 JSON 文件"。临时文件与目标文件
//! 位于同一目录，保证 `rename` 不跨文件系统。

use faio_core::error::{FuzzForgeError, Result};
use serde::Serialize;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// 进程内临时文件序号，保证同一进程并发写时临时名不冲突。
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn tmp_file_name() -> String {
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!(".tmp-{}-{}-{}", std::process::id(), seq, nanos)
}

/// 原子地把 `bytes` 写到 `path`。
///
/// 步骤：写临时文件 -> `fsync` 文件 -> `rename` 覆盖目标 -> `fsync` 父目录。
/// 父目录不存在时会自动创建。失败时尽力清理临时文件。
pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or_else(|| {
        FuzzForgeError::state(format!("目标路径没有父目录: {}", path.display()))
    })?;
    fs::create_dir_all(parent).map_err(|e| FuzzForgeError::io(parent, e))?;

    let tmp = parent.join(tmp_file_name());
    let result = write_then_rename(&tmp, path, bytes, parent);
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn write_then_rename(tmp: &Path, path: &Path, bytes: &[u8], parent: &Path) -> Result<()> {
    let mut file = File::create(tmp).map_err(|e| FuzzForgeError::io(tmp, e))?;
    file.write_all(bytes)
        .map_err(|e| FuzzForgeError::io(tmp, e))?;
    // 先把数据刷到盘上，rename 才有意义。
    file.sync_all().map_err(|e| FuzzForgeError::io(tmp, e))?;
    drop(file);

    fs::rename(tmp, path).map_err(|e| FuzzForgeError::io(path, e))?;
    // 再把"目录项"刷到盘上，rename 才算真正持久化。
    sync_dir(parent)
}

/// 序列化为 pretty JSON 后原子写。
pub fn atomic_write_json<T>(path: &Path, value: &T) -> Result<()>
where
    T: Serialize + ?Sized,
{
    let bytes = serde_json::to_vec_pretty(value)?;
    atomic_write(path, &bytes)
}

/// 对目录调用 `fsync`，让目录项变更持久化。
///
/// 仅支持类 Unix 文件系统（本项目只在 WSL 的 ext4 上跑）。目录不存在会返回
/// [`FuzzForgeError::Io`]。
pub fn sync_dir(dir: &Path) -> Result<()> {
    let handle = File::open(dir).map_err(|e| FuzzForgeError::io(dir, e))?;
    handle.sync_all().map_err(|e| FuzzForgeError::io(dir, e))
}
