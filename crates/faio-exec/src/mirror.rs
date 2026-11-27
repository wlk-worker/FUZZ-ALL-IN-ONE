//! 共享内存镜像：崩溃前就把输入写进另一个进程可见的地方。
//!
//! 背景（2026-11-18 实测）：harfbuzz 深递归栈溢出 239 次，artifact 一个都没留下——
//! 栈耗尽时连 ASan 的备用信号栈都投递不进去（内核日志 `overflowed sigaltstack`），
//! 进程裸死、libFuzzer 来不及写盘。调大栈会把这个漏洞藏掉，不能做。
//!
//! 解法：让输入在目标执行**之前**就落到 `/dev/shm` 的环形槽位里，崩溃后由编排器
//! （不会死的进程）读出来，再单输入重放确认。不依赖死亡方式、不依赖信号处理器。
//!
//! 布局（与 `ffz_mirror.c` 必须一致）：
//! ```text
//! header: magic(8) | ring(4) | maxlen(4)
//! rec[i]: seq(8)   | len(4)  | bytes(maxlen)
//! ```

use std::io::{Seek, Write};
use std::path::{Path, PathBuf};

pub const MIRROR_MAGIC: u64 = 0x314D_5A4F_465A_5A46; // "FZZFOZM1"
pub const HEADER: usize = 16;
pub const DEFAULT_RING: u32 = 8;
pub const DEFAULT_MAXLEN: u32 = 262_144;

/// 一条镜像记录。
#[derive(Debug, Clone, PartialEq)]
pub struct MirrorRecord {
    pub seq: u64,
    pub bytes: Vec<u8>,
}

fn record_size(max_len: u32) -> usize {
    8 + 4 + max_len as usize
}

/// 初始化槽位文件（创建/截断到正确大小并写 header）。
///
/// 幂等：已存在且尺寸正确时只覆盖 header。
pub fn init_slot(path: &Path, ring: u32, max_len: u32) -> std::io::Result<()> {
    let ring = ring.max(1);
    let total = HEADER + (ring as usize) * record_size(max_len);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(path)?;
    if (f.metadata()?.len() as usize) != total {
        f.set_len(total as u64)?;
    }
    f.seek(std::io::SeekFrom::Start(0))?;
    f.write_all(&MIRROR_MAGIC.to_le_bytes())?;
    f.write_all(&ring.to_le_bytes())?;
    f.write_all(&max_len.to_le_bytes())?;
    f.flush()?;
    Ok(())
}

/// 读槽位里所有完整记录，按 seq 降序（最新在前）。
///
/// 只返回 `seq != 0` 的完整记录；长度超过 max_len 的视为损坏跳过。
pub fn read_records(path: &Path) -> Vec<MirrorRecord> {
    let Ok(data) = std::fs::read(path) else {
        return Vec::new();
    };
    if data.len() < HEADER {
        return Vec::new();
    }
    let magic = u64::from_le_bytes(data[0..8].try_into().unwrap_or([0; 8]));
    if magic != MIRROR_MAGIC {
        return Vec::new();
    }
    let ring = u32::from_le_bytes(data[8..12].try_into().unwrap_or([0; 4])).max(1);
    let max_len = u32::from_le_bytes(data[12..16].try_into().unwrap_or([0; 4]));
    let rec = record_size(max_len);
    let mut out = Vec::new();
    for i in 0..ring as usize {
        let off = HEADER + i * rec;
        if off + rec > data.len() {
            break;
        }
        let seq = u64::from_le_bytes(data[off..off + 8].try_into().unwrap_or([0; 8]));
        if seq == 0 {
            continue;
        }
        let len = u32::from_le_bytes(data[off + 8..off + 12].try_into().unwrap_or([0; 4]));
        if len > max_len {
            continue;
        }
        let bytes = data[off + 12..off + 12 + len as usize].to_vec();
        out.push(MirrorRecord { seq, bytes });
    }
    out.sort_by_key(|r| std::cmp::Reverse(r.seq));
    out
}

/// 在 harness 的 `LLVMFuzzerTestOneInput` 开头插入镜像调用。
///
/// 必须放在函数体**第一行**：目标是"进入目标之前就落盘"。
/// 返回 `None` 表示找不到入口（调用方应静默降级，不能因此让 harness 编不过）。
pub fn inject_record_call(src: &str) -> Option<String> {
    let needle = "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)";
    let alt = "int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size)";
    let (pos, head) = if let Some(p) = src.find(needle) {
        (p, needle)
    } else if let Some(p) = src.find(alt) {
        (p, alt)
    } else {
        return None;
    };
    let brace = src[pos + head.len()..].find('{')? + pos + head.len();
    let mut out = String::with_capacity(src.len() + 64);
    out.push_str(&src[..=brace]);
    out.push_str("\n  ffz_mirror_record(data, size); /* 崩溃前落盘（可选机制） */");
    out.push_str(&src[brace + 1..]);
    Some(out)
}

/// 槽位文件路径（按 base + 切片 id 生成）。
pub fn slot_path(base: &Path, slice: &str) -> PathBuf {
    base.join(format!(".mirror/{slice}.slot"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ffz_m_{}_{}", std::process::id(), name));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// 初始化后读回来是空的（没有记录）。
    #[test]
    fn empty_after_init() {
        let d = tmp("a");
        let p = d.join("s.slot");
        init_slot(&p, 4, 1024).unwrap();
        assert!(read_records(&p).is_empty());
    }

    /// 手工按布局写一条，读回来必须一致。
    #[test]
    fn reads_back_written_record() {
        let d = tmp("b");
        let p = d.join("s.slot");
        init_slot(&p, 2, 64).unwrap();
        // 直接按布局写：header(16) + rec0
        let mut buf = std::fs::read(&p).unwrap();
        let payload = b"hello";
        let off = HEADER;
        buf[off..off + 8].copy_from_slice(&7u64.to_le_bytes());
        buf[off + 8..off + 12].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        buf[off + 12..off + 12 + payload.len()].copy_from_slice(payload);
        std::fs::write(&p, &buf).unwrap();
        let recs = read_records(&p);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].seq, 7);
        assert_eq!(recs[0].bytes, payload.to_vec());
    }

    /// 注入：调用必须在函数体第一行；找不到入口返回 None。
    #[test]
    fn injects_first_statement() {
        let src = "#include <stdint.h>\nint LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n  if (size < 4) return 0;\n  return 0;\n}\n";
        let out = inject_record_call(src).expect("应能注入");
        assert!(out.contains("ffz_mirror_record(data, size);"));
        let call = out.find("ffz_mirror_record").unwrap();
        let body = out.find("if (size < 4)").unwrap();
        assert!(call < body, "镜像调用必须在函数体最前面");
        assert!(inject_record_call("void nothing(void) {}").is_none());
    }
}
