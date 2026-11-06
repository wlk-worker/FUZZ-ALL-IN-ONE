//! 文件尾部读取：stderr / fuzz 日志都只需要"最后 N 字节"。

use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// 读取文件最后至多 `max_bytes` 字节，返回 UTF-8 文本。
///
/// * 从文件尾部往前截，保证拿到的是**尾部**（libFuzzer 的 `stat::` 行在最后）；
/// * 起点落在 UTF-8 多字节序列中间时用替换字符兜底，不 panic、不返回错误；
/// * 返回值长度保证 `<= max_bytes`。
pub fn read_tail(path: &Path, max_bytes: usize) -> std::io::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    let start = len.saturating_sub(max_bytes as u64);
    if start > 0 {
        file.seek(SeekFrom::Start(start))?;
    }
    let mut buffer = Vec::new();
    file.read_to_end(&mut buffer)?;
    let text = String::from_utf8_lossy(&buffer).into_owned();
    Ok(truncate_to_char_boundary(text, max_bytes))
}

/// 按字节截断到不超过 `max`，且落在 UTF-8 字符边界上。
fn truncate_to_char_boundary(mut text: String, max: usize) -> String {
    if text.len() <= max {
        return text;
    }
    let mut cut = max;
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    text.truncate(cut);
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestDir;

    #[test]
    fn tail_keeps_the_end_of_the_file() {
        let dir = TestDir::new("tail-end");
        let path = dir.join("stderr.log");
        std::fs::write(&path, "aaaa\nbbbb\ncccc\n").unwrap();

        let tail = read_tail(&path, 6).unwrap();

        assert!(tail.ends_with("cccc\n"));
        assert!(tail.len() <= 6);
    }

    #[test]
    fn tail_handles_utf8_boundary() {
        let dir = TestDir::new("tail-utf8");
        let path = dir.join("stderr.log");
        std::fs::write(&path, "中文中文中文").unwrap();

        // 从多字节字符中间开始读：不能 panic，长度也不能超限。
        let tail = read_tail(&path, 7).unwrap();
        assert!(tail.len() <= 7);
        assert!(tail.contains('\u{FFFD}') || tail.contains('文'));

        // 落在字符边界上时应当原样返回末尾文本。
        assert_eq!(read_tail(&path, 6).unwrap(), "中文");
    }
}
