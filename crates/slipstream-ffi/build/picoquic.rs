use crate::openssl::OpenSslPaths;
use crate::util::locate_repo_root;
use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

pub(crate) struct PicoquicLibs {
    pub(crate) search_dirs: Vec<PathBuf>,
    pub(crate) libs: Vec<&'static str>,
}

pub(crate) fn build_picoquic(
    openssl_paths: &OpenSslPaths,
    target: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let root = locate_repo_root().ok_or("Could not locate repository root for picoquic build")?;
    let script = root.join("scripts").join("build_picoquic.sh");
    if !script.exists() {
        return Err("scripts/build_picoquic.sh not found; run git submodule update --init --recursive vendor/picoquic".into());
    }
    let picoquic_dir = env::var_os("PICOQUIC_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("vendor").join("picoquic"));
    if !picoquic_dir.exists() {
        return Err("picoquic submodule missing; run git submodule update --init --recursive vendor/picoquic".into());
    }
    let build_dir = env::var_os("PICOQUIC_BUILD_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join(".picoquic-build"));

    // First attempt. With OpenSSL 3 + Clang 16+, picotls's test CLI
    // (t/cli.c) uses a deprecated FILE-based API (PEM_read_PrivateKey) that
    // Clang treats as a hard error. This attempt normally fails at ~85%
    // even though all the libraries we need are already built.
    let status = run_build_script(&script, &picoquic_dir, &build_dir, target, openssl_paths)?;
    if !status.success() {
        eprintln!(
            "cargo:warning=picoquic build failed — patching picotls CMakeLists.txt and retrying..."
        );
        patch_picotls_cmake(&build_dir);
        let retry_status =
            run_build_script(&script, &picoquic_dir, &build_dir, target, openssl_paths)?;
        if !retry_status.success() {
            return Err("picoquic auto-build failed even after patching picotls".into());
        }
    }
    Ok(())
}

/// Run scripts/build_picoquic.sh with all required env vars.
/// Separate function so build_picoquic can invoke it twice (initial + retry).
fn run_build_script(
    script: &Path,
    picoquic_dir: &Path,
    build_dir: &Path,
    target: &str,
    openssl_paths: &OpenSslPaths,
) -> Result<std::process::ExitStatus, Box<dyn std::error::Error>> {
    let mut command = Command::new(script);
    command
        .env("PICOQUIC_DIR", picoquic_dir)
        .env("PICOQUIC_BUILD_DIR", build_dir)
        .env("PICOQUIC_TARGET", target);

    if target.contains("android") {
        if let Ok(value) = env::var("ANDROID_NDK_HOME") {
            command.env("ANDROID_NDK_HOME", value);
        }
        if let Ok(value) = env::var("ANDROID_ABI") {
            command.env("ANDROID_ABI", value);
        }
        if let Ok(value) = env::var("ANDROID_PLATFORM") {
            command.env("ANDROID_PLATFORM", value);
        }
    }

    if let Some(root) = &openssl_paths.root {
        command.env("OPENSSL_ROOT_DIR", root);
        command.env("OPENSSL_USE_STATIC_LIBS", "TRUE");
        command.env("OPENSSL_STATIC", "1");

        let crypto_a = find_openssl_lib(root, "crypto");
        let ssl_a = find_openssl_lib(root, "ssl");
        if let Some(p) = &crypto_a {
            command.env("OPENSSL_CRYPTO_LIBRARY", p);
        }
        if let Some(p) = &ssl_a {
            command.env("OPENSSL_SSL_LIBRARY", p);
        }

        let cflags_downgrade = concat!(
            "-Wno-error=implicit-function-declaration ",
            "-Wno-error=int-conversion ",
            "-Wno-error=unused-variable ",
            "-Wno-error=unused-but-set-variable ",
            "-Wno-error=shift-count-overflow ",
            "-Wno-error=incompatible-pointer-types ",
            "-Wno-error=deprecated-declarations"
        );

        let existing_cflags = env::var("CFLAGS").unwrap_or_default();
        let combined_cflags = if existing_cflags.is_empty() {
            cflags_downgrade.to_string()
        } else {
            format!("{} {}", existing_cflags, cflags_downgrade)
        };
        command.env("CFLAGS", &combined_cflags);

        // NOTE: -DCMAKE_C_FLAGS is NOT passed as a CMAKE_ARGS entry.
        // The value contains spaces, so the build script's shell word-splits
        // CMAKE_ARGS and cmake only sees the first token. Instead, the patch
        // to picotls's CMakeLists.txt (patch_picotls_cmake) prepends
        // add_compile_options(-Wno-error=...) directly.
        let mut cmake_flags: Vec<String> = vec![
            "-DOPENSSL_USE_STATIC_LIBS=TRUE".to_string(),
            "-DBUILD_TESTING=OFF".to_string(),
            "-DPTLS_BUILD_TESTS=OFF".to_string(),
            format!("-DOPENSSL_ROOT_DIR={}", root.display()),
        ];
        if let Some(inc) = openssl_paths.include.as_ref() {
            cmake_flags.push(format!("-DOPENSSL_INCLUDE_DIR={}", inc.display()));
        }
        if let Some(p) = &crypto_a {
            cmake_flags.push(format!("-DOPENSSL_CRYPTO_LIBRARY={}", p.display()));
        }
        if let Some(p) = &ssl_a {
            cmake_flags.push(format!("-DOPENSSL_SSL_LIBRARY={}", p.display()));
        }

        let existing = env::var("CMAKE_ARGS").unwrap_or_default();
        let new_flags = cmake_flags.join(" ");
        let combined = if existing.is_empty() {
            new_flags.clone()
        } else {
            format!("{} {}", existing, new_flags)
        };
        command.env("CMAKE_ARGS", &combined);

        eprintln!("cargo:warning=picoquic CMAKE_ARGS: {}", combined);
        eprintln!("cargo:warning=picoquic CFLAGS: {}", combined_cflags);
    }

    let prefer_static_openssl = cfg!(feature = "openssl-static");
    let openssl_no_vendor = env::var_os("OPENSSL_NO_VENDOR").is_some();
    let explicit_static = env::var_os("OPENSSL_USE_STATIC_LIBS").is_some();
    if prefer_static_openssl && !openssl_no_vendor && !explicit_static {
        command.env("OPENSSL_USE_STATIC_LIBS", "TRUE");
    }
    if let Some(include) = &openssl_paths.include {
        command.env("OPENSSL_INCLUDE_DIR", include);
    }

    Ok(command.status()?)
}

/// Comment out picotls's test executables (cli, test-*.t) in CMakeLists.txt.
///
/// Why: Clang 16+ treats -Wimplicit-function-declaration and -Wint-conversion
/// as default errors. picotls's t/cli.c calls PEM_read_PrivateKey — a
/// FILE-based OpenSSL 3 API hidden when OPENSSL_NO_STDIO is defined (which
/// openssl-src does). We don't need any test executables for
/// slipstream-client/server, so disabling them is the cleanest fix.
///
/// Also prepends add_compile_options(-Wno-error=...) after PROJECT() so any
/// remaining target that hits OpenSSL 3 deprecation warnings compiles with
/// warnings instead of failing.
///
/// Handles: ADD_EXECUTABLE (case-insensitive), ADD_SUBDIRECTORY(t...),
/// INSTALL(TARGETS cli ...), ADD_TEST that references cli/test-*.
fn patch_picotls_cmake(build_dir: &Path) {
    let picotls_cmake = build_dir
        .join("_deps")
        .join("picotls-src")
        .join("CMakeLists.txt");
    if !picotls_cmake.exists() {
        eprintln!(
            "cargo:warning=picotls CMakeLists.txt not found at {:?} — skipping patch",
            picotls_cmake
        );
        return;
    }

    let content = match std::fs::read_to_string(&picotls_cmake) {
        Ok(c) => c,
        Err(e) => {
            eprintln!(
                "cargo:warning=could not read picotls CMakeLists.txt: {}",
                e
            );
            return;
        }
    };

    if content.contains("[picoquic-ffi-patch]") {
        eprintln!("cargo:warning=picotls CMakeLists.txt already patched — skipping");
        return;
    }

    let mut out = String::new();
    let mut in_disabled_block = false;
    let mut disabled_lines = 0u32;

    for line in content.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_lowercase();

        if in_disabled_block {
            out.push_str("# [picoquic-ffi-patch] ");
            out.push_str(line);
            out.push('\n');
            disabled_lines += 1;
            if trimmed.ends_with(')') {
                in_disabled_block = false;
            }
            continue;
        }

        let is_executable_target = lower.starts_with("add_executable(");
        let is_t_subdir = lower.starts_with("add_subdirectory(t")
            || lower.starts_with("add_subdirectory(tests");
        let is_cli_install = lower.starts_with("install(targets")
            && (lower.contains("(cli ") || lower.contains(" cli ") || lower.contains("(cli)"));
        let is_cli_test = lower.starts_with("add_test(")
            && (lower.contains("cli") || lower.contains("test-"));

        if is_executable_target || is_t_subdir || is_cli_install || is_cli_test {
            out.push_str("# [picoquic-ffi-patch] ");
            out.push_str(line);
            out.push('\n');
            disabled_lines += 1;
            if !trimmed.ends_with(')') {
                in_disabled_block = true;
            }
            continue;
        }

        out.push_str(line);
        out.push('\n');
    }

    // Insert add_compile_options after PROJECT() so any remaining target
    // using deprecated OpenSSL 3 APIs compiles with warnings instead of
    // hard errors. Must be after project() so cmake_minimum_required and
    // project() run first.
    let mut final_content = String::new();
    let mut options_inserted = false;
    for line in out.lines() {
        final_content.push_str(line);
        final_content.push('\n');
        if !options_inserted {
            let l = line.trim().to_lowercase();
            if l.starts_with("project(") && line.contains(')') {
                final_content.push_str(
                    "\n# [picoquic-ffi-patch] Downgrade Clang 16+ default errors\n\
                     # for OpenSSL 3 deprecated APIs (PEM_read_PrivateKey etc).\n\
                     add_compile_options(-Wno-error=implicit-function-declaration)\n\
                     add_compile_options(-Wno-error=int-conversion)\n\
                     add_compile_options(-Wno-error=deprecated-declarations)\n\
                     add_compile_options(-Wno-error=unused-variable)\n\
                     add_compile_options(-Wno-error=unused-but-set-variable)\n\
                     add_compile_options(-Wno-error=incompatible-pointer-types)\n\
                     add_compile_options(-Wno-error=shift-count-overflow)\n\n",
                );
                options_inserted = true;
            }
        }
    }

    match std::fs::write(&picotls_cmake, &final_content) {
        Ok(_) => eprintln!(
            "cargo:warning=Patched picotls CMakeLists.txt ({} lines disabled, options inserted={})",
            disabled_lines, options_inserted
        ),
        Err(e) => eprintln!(
            "cargo:warning=failed to write picotls CMakeLists.txt: {}",
            e
        ),
    }
}

/// Find `lib<name>.a` under an OpenSSL install root.
fn find_openssl_lib(root: &Path, name: &str) -> Option<PathBuf> {
    let candidates = [
        root.join("lib").join(format!("lib{}.a", name)),
        root.join("lib64").join(format!("lib{}.a", name)),
        root.join(format!("lib{}.a", name)),
    ];
    candidates.into_iter().find(|p| p.exists())
}

pub(crate) fn locate_picoquic_include_dir() -> Option<PathBuf> {
    if let Ok(dir) = env::var("PICOQUIC_INCLUDE_DIR") {
        let candidate = PathBuf::from(dir);
        if has_picoquic_internal_header(&candidate) {
            return Some(candidate);
        }
    }

    if let Ok(dir) = env::var("PICOQUIC_DIR") {
        let candidate = PathBuf::from(&dir);
        if has_picoquic_internal_header(&candidate) {
            return Some(candidate);
        }
        let candidate = Path::new(&dir).join("picoquic");
        if has_picoquic_internal_header(&candidate) {
            return Some(candidate);
        }
    }

    if let Some(root) = locate_repo_root() {
        let candidate = root.join("vendor").join("picoquic").join("picoquic");
        if has_picoquic_internal_header(&candidate) {
            return Some(candidate);
        }
    }

    None
}

pub(crate) fn locate_picoquic_lib_dir(is_windows: bool, target: &str) -> Option<PathBuf> {
    if let Ok(dir) = env::var("PICOQUIC_LIB_DIR") {
        let candidate = PathBuf::from(dir);
        if has_picoquic_libs(&candidate) {
            return Some(candidate);
        }
    }

    if let Ok(dir) = env::var("PICOQUIC_BUILD_DIR") {
        let build_dir = PathBuf::from(&dir);
        if is_windows {
            for candidate in windows_stage_candidates(&build_dir, target) {
                if has_picoquic_libs(&candidate) {
                    return Some(candidate);
                }
            }
        }
        if has_picoquic_libs(&build_dir) {
            return Some(build_dir);
        }
        let candidate = Path::new(&dir).join("picoquic");
        if has_picoquic_libs(&candidate) {
            return Some(candidate);
        }
    }

    if let Some(root) = locate_repo_root() {
        let build_dir = root.join(".picoquic-build");
        if is_windows {
            for candidate in windows_stage_candidates(&build_dir, target) {
                if has_picoquic_libs(&candidate) {
                    return Some(candidate);
                }
            }
        }
        if has_picoquic_libs(&build_dir) {
            return Some(build_dir);
        }
        let candidate = root.join(".picoquic-build").join("picoquic");
        if has_picoquic_libs(&candidate) {
            return Some(candidate);
        }
    }

    None
}

pub(crate) fn locate_picotls_include_dir() -> Option<PathBuf> {
    if let Ok(dir) = env::var("PICOTLS_INCLUDE_DIR") {
        let candidate = PathBuf::from(dir);
        if has_picotls_header(&candidate) {
            return Some(candidate);
        }
    }

    if let Ok(dir) = env::var("PICOQUIC_BUILD_DIR") {
        let candidate = Path::new(&dir)
            .join("_deps")
            .join("picotls-src")
            .join("include");
        if has_picotls_header(&candidate) {
            return Some(candidate);
        }
    }

    if let Ok(dir) = env::var("PICOQUIC_LIB_DIR") {
        let candidate = Path::new(&dir)
            .join("_deps")
            .join("picotls-src")
            .join("include");
        if has_picotls_header(&candidate) {
            return Some(candidate);
        }
        if let Some(parent) = Path::new(&dir).parent() {
            let candidate = parent.join("_deps").join("picotls-src").join("include");
            if has_picotls_header(&candidate) {
                return Some(candidate);
            }
        }
    }

    if let Some(root) = locate_repo_root() {
        let candidate = root
            .join(".picoquic-build")
            .join("_deps")
            .join("picotls-src")
            .join("include");
        if has_picotls_header(&candidate) {
            return Some(candidate);
        }
        let candidate = root.join("vendor").join("picotls").join("include");
        if has_picotls_header(&candidate) {
            return Some(candidate);
        }
        let candidate = root
            .join("vendor")
            .join("picoquic")
            .join("picotls")
            .join("include");
        if has_picotls_header(&candidate) {
            return Some(candidate);
        }
    }

    None
}

pub(crate) fn resolve_picoquic_libs(dir: &Path) -> Option<PicoquicLibs> {
    if let Some(libs) = resolve_picoquic_libs_single_dir(dir) {
        return Some(PicoquicLibs {
            search_dirs: vec![dir.to_path_buf()],
            libs,
        });
    }

    let mut picotls_dirs = vec![dir.join("_deps").join("picotls-build")];
    if let Some(parent) = dir.parent() {
        picotls_dirs.push(parent.join("_deps").join("picotls-build"));
    }
    for picotls_dir in picotls_dirs {
        if let Some(libs) = resolve_picoquic_libs_split(dir, &picotls_dir) {
            let mut search_dirs = vec![dir.to_path_buf()];
            if picotls_dir != dir && !search_dirs.contains(&picotls_dir) {
                search_dirs.push(picotls_dir);
            }
            return Some(PicoquicLibs { search_dirs, libs });
        }
    }

    if let Some(parent) = dir.parent() {
        if let Some(libs) = resolve_picoquic_libs_split(parent, dir) {
            return Some(PicoquicLibs {
                search_dirs: vec![parent.to_path_buf(), dir.to_path_buf()],
                libs,
            });
        }
        if let Some(grandparent) = parent.parent() {
            if let Some(libs) = resolve_picoquic_libs_split(grandparent, dir) {
                return Some(PicoquicLibs {
                    search_dirs: vec![grandparent.to_path_buf(), dir.to_path_buf()],
                    libs,
                });
            }
        }
    }

    None
}

fn has_picoquic_internal_header(dir: &Path) -> bool {
    dir.join("picoquic_internal.h").exists()
}

fn has_picotls_header(dir: &Path) -> bool {
    dir.join("picotls.h").exists()
}

fn windows_stage_candidates(dir: &Path, target: &str) -> Vec<PathBuf> {
    let preferred_platform = if target.contains("aarch64") {
        "ARM64"
    } else {
        "x64"
    };
    vec![
        dir.join("windows").join(preferred_platform).join("Release"),
        dir.join(preferred_platform).join("Release"),
    ]
}

fn has_picoquic_libs(dir: &Path) -> bool {
    resolve_picoquic_libs(dir).is_some()
}

fn resolve_picoquic_libs_single_dir(dir: &Path) -> Option<Vec<&'static str>> {
    const REQUIRED: [(&[&str], &[&str]); 4] = [
        (
            &["picoquic_core", "picoquic-core", "picoquic"],
            &["a", "lib"],
        ),
        (&["picotls_core", "picotls-core"], &["a", "lib"]),
        (&["picotls_openssl", "picotls-openssl"], &["a", "lib"]),
        (&["picotls_minicrypto", "picotls-minicrypto"], &["a", "lib"]),
    ];
    let mut libs = Vec::with_capacity(REQUIRED.len() + 1);
    for (names, extensions) in REQUIRED {
        libs.push(find_lib_variant(dir, names, extensions)?);
    }
    if let Some(fusion) =
        find_lib_variant(dir, &["picotls_fusion", "picotls-fusion"], &["a", "lib"])
    {
        libs.insert(3, fusion);
    }
    append_picotls_minicrypto_support_libs(dir, &mut libs);
    Some(libs)
}

fn resolve_picoquic_libs_split(
    picoquic_dir: &Path,
    picotls_dir: &Path,
) -> Option<Vec<&'static str>> {
    let picoquic_core = find_lib_variant(
        picoquic_dir,
        &["picoquic_core", "picoquic-core", "picoquic"],
        &["a", "lib"],
    )?;
    let picotls_core = find_lib_variant(
        picotls_dir,
        &["picotls_core", "picotls-core"],
        &["a", "lib"],
    )?;
    let picotls_minicrypto = find_lib_variant(
        picotls_dir,
        &["picotls_minicrypto", "picotls-minicrypto"],
        &["a", "lib"],
    )?;
    let picotls_openssl = find_lib_variant(
        picotls_dir,
        &["picotls_openssl", "picotls-openssl"],
        &["a", "lib"],
    )?;
    let mut libs = vec![picoquic_core, picotls_core, picotls_openssl];
    if let Some(fusion) = find_lib_variant(
        picotls_dir,
        &["picotls_fusion", "picotls-fusion"],
        &["a", "lib"],
    ) {
        libs.push(fusion);
    }
    libs.push(picotls_minicrypto);
    append_picotls_minicrypto_support_libs(picotls_dir, &mut libs);
    Some(libs)
}

fn append_picotls_minicrypto_support_libs(dir: &Path, libs: &mut Vec<&'static str>) {
    if let (Some(cifra), Some(microecc)) = (
        find_lib_variant(dir, &["cifra"], &["lib"]),
        find_lib_variant(dir, &["microecc"], &["lib"]),
    ) {
        libs.push(cifra);
        libs.push(microecc);
        return;
    }

    if let Some(deps) = find_lib_variant(
        dir,
        &["picotls_minicrypto_deps", "picotls-minicrypto-deps"],
        &["a", "lib"],
    ) {
        libs.push(deps);
    }
}

fn find_lib_variant<'a>(dir: &Path, names: &[&'a str], extensions: &[&str]) -> Option<&'a str> {
    for name in names {
        for extension in extensions {
            let path = match *extension {
                "a" => dir.join(format!("lib{}.a", name)),
                "lib" => dir.join(format!("{}.lib", name)),
                _ => continue,
            };
            if path.exists() {
                return Some(name);
            }
        }
    }
    None
}
