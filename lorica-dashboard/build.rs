use std::env;
use std::path::Path;
use std::process::Command;

fn main() {
    let frontend_dir = Path::new("frontend");

    // Re-run build.rs when frontend sources change
    println!("cargo:rerun-if-changed=frontend/src");
    println!("cargo:rerun-if-changed=frontend/index.html");
    println!("cargo:rerun-if-changed=frontend/package.json");
    println!("cargo:rerun-if-changed=frontend/pnpm-lock.yaml");
    println!("cargo:rerun-if-changed=frontend/vite.config.ts");

    // Skip frontend build if SKIP_FRONTEND_BUILD is set (for CI or quick Rust-only builds)
    if env::var("SKIP_FRONTEND_BUILD").is_ok() {
        ensure_dist_exists(frontend_dir);
        return;
    }

    // The dependencies come from pnpm-lock.yaml and nothing else, as in CI
    // and every image: the lock file is the one the security overrides and
    // the release-age floor of pnpm-workspace.yaml apply to, and
    // `--frozen-lockfile` refuses to resolve anything past it. `pnpm` runs
    // the version package.json's `packageManager` pins, through corepack's
    // shim (`corepack enable pnpm` on Node 22) or pnpm 10's own version
    // management.
    let node_modules = frontend_dir.join("node_modules");
    if !node_modules.exists() {
        let status = Command::new("pnpm")
            .args(["install", "--frozen-lockfile"])
            .current_dir(frontend_dir)
            .status()
            .expect("failed to run pnpm - on Node 22, `corepack enable pnpm` provides it");
        assert!(status.success(), "pnpm install --frozen-lockfile failed");
    }

    // Build the frontend
    let status = Command::new("pnpm")
        .args(["run", "build"])
        .current_dir(frontend_dir)
        .status()
        .expect("failed to run pnpm run build - on Node 22, `corepack enable pnpm` provides pnpm");
    assert!(status.success(), "frontend build failed");
}

fn ensure_dist_exists(frontend_dir: &Path) {
    let dist = frontend_dir.join("dist");
    if !dist.exists() {
        std::fs::create_dir_all(&dist).expect("failed to create dist directory");
        // Create a minimal index.html so rust-embed has something to embed
        std::fs::write(
            dist.join("index.html"),
            "<!doctype html><html><body><p>Frontend not built. Run pnpm run build in lorica-dashboard/frontend/</p></body></html>",
        )
        .expect("failed to write placeholder index.html");
    }
}
