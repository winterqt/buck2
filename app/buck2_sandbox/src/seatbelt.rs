use std::ffi::CString;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::ptr;

unsafe extern "C" {
    fn sandbox_init_with_parameters(
        profile: *const libc::c_char,
        flags: u64,
        parameters: *const *const libc::c_char,
        errorbuf: *mut *mut libc::c_char,
    ) -> libc::c_int;
}

pub fn setup_seatbelt_pre_exec(cmd: &mut Command, paths: &SeatbeltPaths) {
    let mut profile = Some(CString::new(paths.profile()).ok()).flatten();

    unsafe {
        cmd.pre_exec(move || {
            if let Some(profile) = profile.take() {
                let ret =
                    sandbox_init_with_parameters(profile.as_ptr(), 0, ptr::null(), ptr::null_mut());

                if ret != 0 {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::Other,
                        format!("got {ret} from sandbox_init_with_parameters"),
                    ))
                } else {
                    Ok(())
                }
            } else {
                Ok(())
            }
        });
    }
}

/// Collect the read/write paths to pass to the forkserver for Seatbelt enforcement.
pub struct SeatbeltPaths {
    pub read_paths: Vec<String>,
    pub write_paths: Vec<String>,
}

impl SeatbeltPaths {
    pub fn new(read_paths: Vec<PathBuf>, write_paths: Vec<PathBuf>) -> Self {
        Self {
            read_paths: read_paths
                .into_iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect(),
            write_paths: write_paths
                .into_iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect(),
        }
    }

    fn profile(&self) -> String {
        let mut profile = String::from("(version 1)\n(deny default)\n"); // TODO: make configurable

        profile.push_str(include_str!("sandbox-defaults.sb"));

        profile.push_str("(allow file-read* file-write* process-exec");
        for path in &self.write_paths {
            profile.push_str(&format!("\t(subpath \"{path}\")\n"));
        }
        profile.push_str(")\n");

        profile.push_str("(allow file-read* file-read-metadata process-exec");
        for path in &self.read_paths {
            profile.push_str(&format!("\t(subpath \"{path}\")\n"));
        }
        profile.push_str("\t(subpath \"/nix\")\n");
        profile.push_str(")\n");

        tracing::debug!("generated sandbox profile:\n{profile}");

        profile
    }
}
