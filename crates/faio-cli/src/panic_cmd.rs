//! `faio panic-table`：重新生成 panic 站点表并落盘。
//!
//! 为什么要单独一条命令：M5 的 triage 只读**带 sha256** 的那份表。表错了，
//! 契约内 panic 会被判成 Candidate（疑似真缺陷）——这是最坏的一类假阳性。

use faio_agents::panic_table::PanicTable;
use faio_core::FuzzForgeError;
use std::path::Path;

pub fn run(src: &Path, out: &Path) -> Result<(), FuzzForgeError> {
    if !src.is_dir() {
        return Err(FuzzForgeError::config(format!(
            "源码树不存在：{}",
            src.display()
        )));
    }
    std::fs::create_dir_all(out).map_err(|e| FuzzForgeError::io(out, e))?;
    let table = PanicTable::scan(src);
    let md = table.render_md();
    let path = out.join("panic_sites.md");
    std::fs::write(&path, md.as_bytes()).map_err(|e| FuzzForgeError::io(&path, e))?;
    let sha = sha256(md.as_bytes());
    let meta = format!(
        "# panic 表元信息\n\n- 契约站点数（文档承诺 # Panics）：{}\n- 未文档化站点数（不吸收）：{}\n- sha256：{}\n- 来源：`{}`\n",
        table.len(),
        table.undocumented_len(),
        sha,
        src.display()
    );
    let meta_path = out.join("panic_sites.meta.md");
    std::fs::write(&meta_path, meta.as_bytes()).map_err(|e| FuzzForgeError::io(&meta_path, e))?;
    println!(
        "panic 契约站点 {} 条，未文档化 {} 条 → {}（sha256={sha}）",
        table.len(),
        table.undocumented_len(),
        path.display()
    );
    Ok(())
}

pub fn sha256(bytes: &[u8]) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(bytes);
    let out = h.finalize();
    let mut s = String::with_capacity(64);
    for b in out {
        s.push_str(&format!("{b:02x}"));
    }
    s
}
