use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=dropit.rc");
    println!("cargo:rerun-if-changed=../../assets/icons/dropit.ico");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    if target_env == "gnu" {
        let res_obj = out_dir.join("dropit_res.o");
        let status = Command::new("windres")
            .args(["-i", "dropit.rc", "-o", res_obj.to_str().unwrap(), "-O", "coff"])
            .status();
        match status {
            Ok(s) if s.success() => {
                println!("cargo:rustc-link-arg-bins={}", res_obj.display());
            }
            Ok(s) => panic!("windres failed with status {s}"),
            Err(e) => println!("cargo:warning=windres not available, skipping icon: {e}"),
        }
    } else if target_env == "msvc" {
        let res_file = out_dir.join("dropit_res.res");
        let status = Command::new("rc")
            .args(["/nologo", &format!("/fo{}", res_file.display()), "dropit.rc"])
            .status();
        match status {
            Ok(s) if s.success() => {
                println!("cargo:rustc-link-arg-bins={}", res_file.display());
            }
            _ => println!("cargo:warning=rc.exe not available, skipping exe icon resource"),
        }
    }
}
