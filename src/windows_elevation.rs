//! Restart Windows tunnel clients through the standard UAC prompt.

#[cfg(windows)]
use std::{
    env, io,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    ptr,
};

#[cfg(windows)]
use anyhow::{Context, Result, ensure};
#[cfg(windows)]
use windows_sys::Win32::{
    Foundation::{ERROR_CANCELLED, WAIT_OBJECT_0},
    System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject},
    UI::{
        Shell::{
            IsUserAnAdmin, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
            ShellExecuteExW,
        },
        WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW, SW_SHOWNORMAL},
    },
};

/// Return the elevated child exit code, or None when this process can continue.
#[cfg(windows)]
pub fn restart_if_needed() -> Result<Option<i32>> {
    // SAFETY: This checks the current process token and takes no arguments.
    if unsafe { IsUserAnAdmin() } != 0 {
        return Ok(None);
    }

    let executable = env::current_exe().context("find the FerrumNet executable")?;
    let directory = env::current_dir().context("read the FerrumNet working directory")?;
    let executable: Vec<_> = executable.as_os_str().encode_wide().chain([0]).collect();
    let directory: Vec<_> = directory.as_os_str().encode_wide().chain([0]).collect();
    let mut parameters = Vec::new();
    for argument in env::args_os().skip(1) {
        if !parameters.is_empty() {
            parameters.push(b' ' as u16);
        }
        append_argument(&mut parameters, argument.encode_wide());
    }
    parameters.push(0);

    let mut launch = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: windows_sys::w!("runas"),
        lpFile: executable.as_ptr(),
        lpParameters: parameters.as_ptr(),
        lpDirectory: directory.as_ptr(),
        nShow: SW_SHOWNORMAL,
        ..Default::default()
    };
    // SAFETY: The launch parameters point to live, NUL-terminated UTF-16 strings.
    if unsafe { ShellExecuteExW(&mut launch) } == 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_CANCELLED as i32) {
            return Ok(Some(ERROR_CANCELLED as i32));
        }
        return Err(error).context("request administrator privileges through Windows UAC");
    }
    ensure!(
        !launch.hProcess.is_null(),
        "Windows did not return an elevated process handle"
    );

    // SAFETY: The shell transfers ownership of this process handle to the caller.
    let child = unsafe { OwnedHandle::from_raw_handle(launch.hProcess) };
    // SAFETY: The owned process handle is live throughout the wait and exit-code query.
    if unsafe { WaitForSingleObject(child.as_raw_handle(), INFINITE) } != WAIT_OBJECT_0 {
        return Err(io::Error::last_os_error()).context("wait for the elevated FerrumNet process");
    }
    let mut code = 0;
    if unsafe { GetExitCodeProcess(child.as_raw_handle(), &mut code) } == 0 {
        return Err(io::Error::last_os_error()).context("read the elevated FerrumNet exit status");
    }
    Ok(Some(code as i32))
}

#[cfg(windows)]
pub fn show_startup_error(error: &anyhow::Error) {
    let message: Vec<_> = format!("{error:#}").encode_utf16().chain([0]).collect();
    // SAFETY: The message and caption are live, NUL-terminated UTF-16 strings.
    unsafe {
        MessageBoxW(
            ptr::null_mut(),
            message.as_ptr(),
            windows_sys::w!("FerrumNet"),
            MB_OK | MB_ICONERROR,
        );
    }
}

fn append_argument(parameters: &mut Vec<u16>, argument: impl IntoIterator<Item = u16>) {
    const QUOTE: u16 = b'"' as u16;
    const BACKSLASH: u16 = b'\\' as u16;
    parameters.push(QUOTE);
    let mut backslashes = 0;
    for character in argument {
        if character == BACKSLASH {
            backslashes += 1;
            continue;
        }
        // The Windows argument parser treats backslashes before a quote as escapes.
        if character == QUOTE {
            backslashes = backslashes * 2 + 1;
        }
        parameters.extend(std::iter::repeat_n(BACKSLASH, backslashes));
        parameters.push(character);
        backslashes = 0;
    }
    parameters.extend(std::iter::repeat_n(BACKSLASH, backslashes * 2));
    parameters.push(QUOTE);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_quoting_preserves_paths_spaces_quotes_and_empty_arguments() {
        let cases = [
            ("", r#""""#),
            (
                r"C:\My Profiles\alice.toml",
                r#""C:\My Profiles\alice.toml""#,
            ),
            (r"C:\My Profiles\", r#""C:\My Profiles\\""#),
            (r#"one\"two"#, r#""one\\\"two""#),
            ("сеть", r#""сеть""#),
        ];
        for (input, expected) in cases {
            let mut quoted = Vec::new();
            append_argument(&mut quoted, input.encode_utf16());
            assert_eq!(String::from_utf16(&quoted).unwrap(), expected);
        }
    }
}
