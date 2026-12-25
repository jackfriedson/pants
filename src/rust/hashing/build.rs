// Copyright 2026 Pants project contributors (see CONTRIBUTORS.md).
// Licensed under the Apache License, Version 2.0 (see LICENSE).

fn main() {
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_NABROK_SHADOW");
    println!("cargo:rerun-if-env-changed=NABROK_FFI_LIB_DIR");

    if std::env::var_os("CARGO_FEATURE_NABROK_SHADOW").is_none() {
        return;
    }

    let lib_dir = std::env::var("NABROK_FFI_LIB_DIR").expect(
        "NABROK_FFI_LIB_DIR must be set to the directory containing libnabrok_ffi.a when feature `nabrok-shadow` is enabled",
    );

    println!("cargo:rerun-if-changed={lib_dir}/libnabrok_ffi.a");
    println!("cargo:rustc-link-search=native={lib_dir}");
    println!("cargo:rustc-link-lib=static=nabrok_ffi");
}
