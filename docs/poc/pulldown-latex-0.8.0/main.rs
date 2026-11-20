//! 最小复现：pulldown-latex 0.8.0 在解析特定输入时于 src/mathml.rs:1106 越界 panic。
//!
//! 用法：`cargo run --release -- <crash-file>`
//!
//! 只用公开 API（`Parser` + `push_mathml`），不依赖任何 fuzz harness。

fn main() {
    let path = std::env::args().nth(1).expect("usage: poc <latex-file>");
    let text = std::fs::read_to_string(&path).expect("read input (must be UTF-8)");

    let storage = pulldown_latex::Storage::new();
    let mut out = String::new();
    let _ = pulldown_latex::push_mathml(
        &mut out,
        pulldown_latex::Parser::new(&text, &storage),
        pulldown_latex::RenderConfig::default(),
    );
    println!("rendered {} bytes", out.len());
}
