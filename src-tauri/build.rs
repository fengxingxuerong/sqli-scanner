// Tauri 构建脚本：编译期准备（如 sidecar 二进制校验）
use std::process::Command;

/// [D386] 源码版本（git 短哈希，脏工作树带 -dirty 后缀）：与前端 vite.config.ts 同口径，
/// 诊断中心据此判断界面/桌面壳是否同一份源码构建。非 git 环境回退 unknown。
fn git_source_rev() -> String {
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".to_string());
    let run = |args: &[&str]| -> String {
        Command::new("git")
            .args(args)
            .current_dir(&dir)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default()
    };
    let rev = run(&["rev-parse", "--short", "HEAD"]);
    if rev.is_empty() {
        return "unknown".to_string();
    }
    let dirty = !run(&["status", "--porcelain", "--untracked-files=no"]).is_empty();
    if dirty {
        format!("{rev}-dirty")
    } else {
        rev
    }
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../.git/HEAD");
    println!("cargo:rerun-if-changed=../.git/index");
    println!("cargo:rustc-env=SQLI_SOURCE_REV={}", git_source_rev());
    tauri_build::build()
}
