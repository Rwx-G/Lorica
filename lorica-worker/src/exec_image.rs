// Copyright 2026 Rwx-G (Lorica)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! What a forked child executes, built whole before the fork.
//!
//! The supervisor is multi-threaded, so between `fork` and `execv` its
//! child may only make async-signal-safe calls: no allocation, no lock,
//! no panic. And a child whose `execv` fails must end there. Returning
//! would leave a second supervisor running on the first one's sockets,
//! database handles and keys.

use std::ffi::CString;
use std::os::raw::c_char;

use crate::WorkerError;

/// The shell's status for a command that could not be executed.
const EXIT_NOT_EXECUTED: i32 = 127;

/// A program and its arguments, ready for `execv` without allocating.
pub(crate) struct ExecImage {
    path: CString,
    /// Owns what `argv` points into.
    _args: Vec<CString>,
    /// NULL-terminated.
    argv: Vec<*const c_char>,
}

impl ExecImage {
    /// `args` is the whole argv, `args[0]` included. Fails on an
    /// interior NUL byte, which no argument of `execv` can carry.
    pub(crate) fn new(path: &str, args: &[String]) -> Result<ExecImage, WorkerError> {
        let c_string = |s: &str| -> Result<CString, WorkerError> {
            CString::new(s).map_err(|_| WorkerError::InvalidExecArg)
        };
        let path = c_string(path)?;
        let args = args
            .iter()
            .map(|arg| c_string(arg))
            .collect::<Result<Vec<CString>, WorkerError>>()?;
        let argv = args
            .iter()
            .map(|arg| arg.as_ptr())
            .chain(std::iter::once(std::ptr::null()))
            .collect();
        Ok(ExecImage {
            path,
            _args: args,
            argv,
        })
    }

    /// Replace the calling process with this image, or end it.
    ///
    /// For a freshly forked child only: it makes two calls, both
    /// async-signal-safe.
    pub(crate) fn exec_or_exit(&self) -> ! {
        // SAFETY: `path` is NUL-terminated and `argv` is a NULL-terminated
        // array of pointers into `_args`, which `self` keeps alive.
        unsafe { nix::libc::execv(self.path.as_ptr(), self.argv.as_ptr()) };
        exit_child()
    }
}

/// End a forked child that will not reach its `execv`, skipping the exit
/// handlers and destructors it inherited from the supervisor.
pub(crate) fn exit_child() -> ! {
    // SAFETY: `_exit` is async-signal-safe and takes any status.
    unsafe { nix::libc::_exit(EXIT_NOT_EXECUTED) }
}
