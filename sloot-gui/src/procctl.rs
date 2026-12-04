//! Pause / resume a running sloot process and change its priority (the Working window's Pause and Background).
//! Windows: NtSuspendProcess / NtResumeProcess (every thread of the process) and SetPriorityClass. Elsewhere:
//! SIGSTOP / SIGCONT and renice through the system tools (a lowered priority cannot be raised again without root).
#![allow(unsafe_code)]

use std::process::Child;

#[cfg(windows)]
mod sys {
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;

    type Handle = *mut core::ffi::c_void;

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtSuspendProcess(h: Handle) -> i32;
        fn NtResumeProcess(h: Handle) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetPriorityClass(h: Handle, class: u32) -> i32;
    }

    pub fn suspend(c: &Child) -> bool {
        // the handle is owned by `c` and stays open while it lives
        unsafe { NtSuspendProcess(c.as_raw_handle() as Handle) >= 0 }
    }

    pub fn resume(c: &Child) -> bool {
        unsafe { NtResumeProcess(c.as_raw_handle() as Handle) >= 0 }
    }

    /// 0 = normal, 1 = below normal, 2 = idle.
    pub fn priority(c: &Child, level: u8) {
        let class = match level {
            0 => 0x20,
            1 => 0x4000,
            _ => 0x40,
        };
        unsafe { SetPriorityClass(c.as_raw_handle() as Handle, class) };
    }
}

#[cfg(not(windows))]
mod sys {
    use std::process::{Child, Command, Stdio};

    fn run(prog: &str, args: &[&str]) -> bool {
        Command::new(prog).args(args).stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success())
    }

    pub fn suspend(c: &Child) -> bool {
        run("kill", &["-STOP", &c.id().to_string()])
    }

    pub fn resume(c: &Child) -> bool {
        run("kill", &["-CONT", &c.id().to_string()])
    }

    pub fn priority(c: &Child, level: u8) {
        if level > 0 {
            run("renice", &["-n", if level == 1 { "10" } else { "19" }, "-p", &c.id().to_string()]);
        }
    }
}

pub fn suspend(c: &Child) -> bool {
    sys::suspend(c)
}

pub fn resume(c: &Child) -> bool {
    sys::resume(c)
}

/// 0 = normal, 1 = below normal, 2 = idle (background).
pub fn priority(c: &Child, level: u8) {
    sys::priority(c, level)
}

#[cfg(all(test, windows))]
mod tests {
    #[test]
    fn suspend_resume_priority() {
        let mut c = std::process::Command::new("ping").args(["-n", "30", "127.0.0.1"]).stdout(std::process::Stdio::null()).spawn().unwrap();
        assert!(super::suspend(&c));
        super::priority(&c, 2);
        assert!(super::resume(&c));
        super::priority(&c, 0);
        c.kill().unwrap();
        let _ = c.wait();
    }
}
