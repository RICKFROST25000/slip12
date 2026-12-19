/// Comment out picotls's test executables (cli, test-*.t) in CMakeLists.txt.
/// Clang 16+ treats implicit function declarations as default errors, and
/// picotls's t/cli.c calls PEM_read_PrivateKey — a FILE-based OpenSSL 3 API
/// that's hidden when OPENSSL_NO_STDIO is defined (which openssl-src
/// does). We don't need any test executables for slipstream-client/server,
/// so disabling them is the cleanest fix.
///
/// Also prepends add_compile_options(-Wno-error=...) after PROJECT() so any
/// remaining target that uses a deprecated OpenSSL 3 API compiles with a
/// warning instead of failing.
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
            eprintln!("cargo:warning=could not read picotls CMakeLists.txt: {}", e);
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

        // Already inside a block we're commenting out.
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

        // Detect start of a block we want to disable.
        // Case-insensitive — picotls uses UPPERCASE commands.
        let is_executable_target = lower.starts_with("add_executable(");
        let is_t_subdir =
            lower.starts_with("add_subdirectory(t") || lower.starts_with("add_subdirectory(tests");
        // install(TARGETS cli ...) — must be disabled or cmake configure fails
        // with "install TARGETS given target 'cli' which does not exist".
        let is_cli_install = lower.starts_with("install(targets")
            && (lower.contains("(cli ") || lower.contains(" cli ") || lower.contains("(cli)"));
        // add_test that references cli or test-*.t executables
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

    // Insert add_compile_options after the PROJECT() line so any remaining
    // target using deprecated OpenSSL 3 APIs compiles with warnings
    // instead of hard errors. Must be after project() so cmake_minimum_required
    // and project() run first.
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
        Err(e) => eprintln!("cargo:warning=failed to write picotls CMakeLists.txt: {}", e),
    }
}
