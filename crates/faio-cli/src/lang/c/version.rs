//! C/C++ 构建系统里的版本号（`configure.ac` / `CMakeLists.txt` / `meson.build` / `Makefile`）。
//!
//! 为什么要单独取：`confirmed` finding 的规则要求写出**影响版本**，而 C 目标没有
//! `Cargo.toml`；取不到版本会让所有确认的漏洞被降级成 near_miss。

use std::path::Path;


/// 源码树 `Cargo.toml` 的 package.version（缺省时不再把 confirmed 卡在 unknown）。
/// 从 C/C++ 的构建系统里取版本号。
///
/// 为什么需要：`confirmed` finding 的规则要求写出**影响版本**
///（`findings.rs` 明确拒绝 `"unknown"`），而 C 目标没有 Cargo.toml，
/// 取不到版本会让所有确认的漏洞被降级成 near_miss——等于白抓。
pub fn c_build_system_version(src: &Path) -> Option<String> {
    // ① autotools: AC_INIT([libwebp], [1.3.1], ...)
    if let Ok(text) = std::fs::read_to_string(src.join("configure.ac")) {
        if let Some(i) = text.find("AC_INIT") {
            let rest = &text[i..];
            let nums: Vec<String> = rest
                .split(|c: char| c == '[' || c == ']' || c == ',' || c == ')' || c == '(')
                .map(|s| s.trim().to_string())
                .filter(|s| {
                    !s.is_empty()
                        && s.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false)
                        && s.chars().any(|c| c == '.')
                })
                .collect();
            if let Some(v) = nums.first() {
                return Some(v.clone());
            }
        }
        // 老写法：AM_INIT_AUTOMAKE([name], [1.2.3])
        if let Ok(text) = std::fs::read_to_string(src.join("configure.in")) {
            let _ = text;
        }
    }
    // ② cmake: project(name VERSION 1.3.1) 或 set(PROJECT_VERSION "1.3.1")
    //
    // **必须先看 project(... VERSION) / PROJECT_VERSION，再退回"任意含 version 的行"**
    // （2026-11-22 实测）：某 C/C++ 媒体库 的 CMakeLists 第一行是
    //   `cmake_minimum_required (VERSION 3.16.3)`
    // 旧实现按顺序扫"含 version 的行"，于是把 **CMake 最低版本 3.16.3**
    // 当成 crate 版本写进了报告（真实版本是 `project(某 C/C++ 媒体库 ... VERSION 1.23.7)`）。
    // 这会让 CVE 比对、上游报告、版本区间全部错位 —— 属于"看起来有值但是错的"。
    if let Ok(text) = std::fs::read_to_string(src.join("CMakeLists.txt")) {
        fn first_version_token(s: &str) -> Option<String> {
            for tok in s.split(|c: char| !(c.is_ascii_alphanumeric() || c == '.')) {
                if tok.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false)
                    && tok.chars().any(|c| c == '.')
                    && tok.len() >= 3
                {
                    return Some(tok.to_string());
                }
            }
            None
        }
        // ②a project(... VERSION x)
        for line in text.lines() {
            let t = line.trim();
            let lower = t.to_ascii_lowercase();
            if lower.contains("project(") && lower.contains("version") {
                if let Some(v) = first_version_token(t) {
                    return Some(v);
                }
            }
        }
        // ②b set(PROJECT_VERSION "x")
        for line in text.lines() {
            let lower = line.trim().to_ascii_lowercase();
            if lower.contains("project_version") {
                if let Some(v) = first_version_token(line) {
                    return Some(v);
                }
            }
        }
        // ②c 兜底：任意含 version 的行，但**跳过 cmake_minimum_required**
        for line in text.lines() {
            let t = line.trim();
            let lower = t.to_ascii_lowercase();
            if lower.contains("cmake_minimum_required") {
                continue;
            }
            if lower.contains("version") {
                if let Some(v) = first_version_token(t) {
                    return Some(v);
                }
            }
        }
    }
    // ③ meson: project('name', 'c', version: '1.3.1')
    if let Ok(text) = std::fs::read_to_string(src.join("meson.build")) {
        for line in text.lines() {
            if line.contains("project(") {
                if let Some(i) = line.find("version:") {
                    let rest = &line[i + 8..];
                    for tok in rest.split(|c: char| {
                        !(c.is_ascii_alphanumeric() || c == '.')
                    }) {
                        if tok.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false)
                            && tok.contains('.')
                        {
                            return Some(tok.to_string());
                        }
                    }
                }
            }
        }
    }
    // ④ git describe --tags（只读，不写）
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(src)
        .args(["describe", "--tags", "--always"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
    // 只认像版本号的（含数字），且去掉前导 v 与 -N-gSHA 后缀
    if v.is_empty() || !v.chars().any(|c| c.is_ascii_digit()) {
        return None;
    }
    let v = v.trim_start_matches('v');
    let v = v.split("-g").next().unwrap_or(v).to_string();
    Some(v)
}
