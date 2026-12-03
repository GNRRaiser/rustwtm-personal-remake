//! A thread's call stack, as Process Explorer's Threads tab shows it.
//!
//! The thread is suspended for the few milliseconds it takes to read its
//! registers and walk its stack, then resumed (always, even on failure).
//! Names come from dbghelp with no symbol server: module exports and any
//! PDB already next to an image. Nothing is downloaded.

use std::sync::Mutex;

use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Diagnostics::Debug::{
    AddrModeFlat, CONTEXT, CONTEXT_FULL_AMD64, GetThreadContext, IMAGEHLP_MODULEW64, STACKFRAME64,
    SYMBOL_INFOW, SYMOPT_DEFERRED_LOADS, SYMOPT_FAIL_CRITICAL_ERRORS, SYMOPT_NO_PROMPTS,
    SYMOPT_UNDNAME, StackWalk64, SymCleanup, SymFromAddrW, SymFunctionTableAccess64,
    SymGetModuleBase64, SymGetModuleInfoW64, SymInitializeW, SymSetOptions,
};
use windows::Win32::System::SystemInformation::IMAGE_FILE_MACHINE_AMD64;
use windows::Win32::System::Threading::{
    GetCurrentProcessId, IsWow64Process, OpenProcess, OpenThread, PROCESS_QUERY_INFORMATION,
    PROCESS_VM_READ, ResumeThread, SuspendThread, THREAD_GET_CONTEXT, THREAD_QUERY_INFORMATION,
    THREAD_SUSPEND_RESUME,
};
use windows::core::PCWSTR;

use crate::handle::OwnedHandle;

/// dbghelp is single-threaded: every call into it goes through this lock.
static DBGHELP: Mutex<()> = Mutex::new(());

/// Frames read at most; a runaway walk on a corrupt stack stops here.
pub const MAX_FRAMES: usize = 64;

/// One frame of a call stack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub address: u64,
    /// `module!function+0xoffset`, `module+0xoffset`, or the bare address.
    pub text: String,
}

/// Registers need 16-byte alignment for `GetThreadContext` on x64.
#[repr(C, align(16))]
struct AlignedContext(CONTEXT);

/// Resumes the thread however the walk ends.
struct Suspended<'a>(&'a OwnedHandle);

impl Drop for Suspended<'_> {
    fn drop(&mut self) {
        // SAFETY: the handle is live and was suspended exactly once by us.
        unsafe { ResumeThread(self.0.raw()) };
    }
}

/// Cleans up dbghelp's state for the process however the walk ends.
struct Symbols(HANDLE);

impl Drop for Symbols {
    fn drop(&mut self) {
        // SAFETY: SymInitializeW succeeded for this handle.
        let _ = unsafe { SymCleanup(self.0) };
    }
}

/// The call stack of thread `tid` in process `pid`, innermost frame first.
pub fn thread_stack(pid: u32, tid: u32) -> Result<Vec<Frame>, String> {
    // Suspending a thread of our own process can deadlock us on a lock it
    // holds (the heap, dbghelp itself), so our own threads are refused.
    // SAFETY: plain call without arguments.
    if pid == unsafe { GetCurrentProcessId() } {
        return Err("Kestrel does not walk its own threads".into());
    }
    let err = |what: &str, e: windows::core::Error| format!("{what}: {}", e.message());
    // SAFETY: plain call; the handle is owned by the wrapper.
    let process = OwnedHandle::new(
        unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid) }
            .map_err(|e| err("Cannot open the process", e))?,
    );
    let mut wow64 = windows::core::BOOL::default();
    // SAFETY: `wow64` is writable.
    unsafe { IsWow64Process(process.raw(), &mut wow64) }
        .map_err(|e| err("Cannot tell the process's architecture", e))?;
    if wow64.as_bool() {
        return Err("Stacks of 32-bit processes are not supported yet".into());
    }
    // SAFETY: plain call; the handle is owned by the wrapper.
    let thread = OwnedHandle::new(
        unsafe {
            OpenThread(
                THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION,
                false,
                tid,
            )
        }
        .map_err(|e| err("Cannot open the thread", e))?,
    );

    let _lock = DBGHELP
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // SAFETY: plain call; options are flags.
    unsafe {
        SymSetOptions(
            SYMOPT_UNDNAME
                | SYMOPT_DEFERRED_LOADS
                | SYMOPT_FAIL_CRITICAL_ERRORS
                | SYMOPT_NO_PROMPTS,
        )
    };
    // An explicit search path keeps dbghelp off _NT_SYMBOL_PATH (which may
    // name a symbol server): only local files are ever read.
    let search: Vec<u16> = std::env::var("SystemRoot")
        .unwrap_or_else(|_| r"C:\Windows".into())
        .encode_utf16()
        .chain([0])
        .collect();
    // SAFETY: `search` is NUL-terminated and outlives the call; `true`
    // loads the process's modules now.
    unsafe { SymInitializeW(process.raw(), PCWSTR(search.as_ptr()), true) }
        .map_err(|e| err("Cannot load the process's modules", e))?;
    let _symbols = Symbols(process.raw());

    // SAFETY: the handle has THREAD_SUSPEND_RESUME.
    if unsafe { SuspendThread(thread.raw()) } == u32::MAX {
        return Err(format!(
            "Cannot pause the thread: {}",
            windows::core::Error::from_thread().message()
        ));
    }
    let _resume = Suspended(&thread);

    let mut context = AlignedContext(CONTEXT {
        ContextFlags: CONTEXT_FULL_AMD64,
        ..Default::default()
    });
    // SAFETY: `context` is 16-byte aligned and writable; the thread is paused.
    unsafe { GetThreadContext(thread.raw(), &mut context.0) }
        .map_err(|e| err("Cannot read the thread's registers", e))?;
    let mut frame = STACKFRAME64::default();
    frame.AddrPC.Offset = context.0.Rip;
    frame.AddrPC.Mode = AddrModeFlat;
    frame.AddrFrame.Offset = context.0.Rbp;
    frame.AddrFrame.Mode = AddrModeFlat;
    frame.AddrStack.Offset = context.0.Rsp;
    frame.AddrStack.Mode = AddrModeFlat;

    let mut addresses = Vec::new();
    while addresses.len() < MAX_FRAMES {
        // SAFETY: handles are live, `frame` and `context` are writable and
        // valid for x64; the routines are dbghelp's own defaults.
        let ok = unsafe {
            StackWalk64(
                u32::from(IMAGE_FILE_MACHINE_AMD64.0),
                process.raw(),
                thread.raw(),
                &mut frame,
                (&raw mut context.0).cast(),
                None,
                Some(function_table_access),
                Some(module_base),
                None,
            )
        };
        if !ok.as_bool() || frame.AddrPC.Offset == 0 {
            break;
        }
        addresses.push(frame.AddrPC.Offset);
    }
    // The registers are read; the thread can run while names are looked up.
    drop(_resume);
    Ok(addresses
        .into_iter()
        .map(|address| Frame {
            address,
            text: name(process.raw(), address),
        })
        .collect())
}

/// dbghelp's own unwind-table lookup, as the callback `StackWalk64` wants.
unsafe extern "system" fn function_table_access(
    process: HANDLE,
    base: u64,
) -> *mut core::ffi::c_void {
    // SAFETY: called by StackWalk64 with the handle it was given, under the
    // dbghelp lock held by `thread_stack`.
    unsafe { SymFunctionTableAccess64(process, base) }
}

/// dbghelp's own module lookup, as the callback `StackWalk64` wants.
unsafe extern "system" fn module_base(process: HANDLE, address: u64) -> u64 {
    // SAFETY: as for `function_table_access`.
    unsafe { SymGetModuleBase64(process, address) }
}

/// `module!function+0xoffset` for `address`, as far as it can be named.
fn name(process: HANDLE, address: u64) -> String {
    let mut module = IMAGEHLP_MODULEW64 {
        SizeOfStruct: size_of::<IMAGEHLP_MODULEW64>() as u32,
        ..Default::default()
    };
    // SAFETY: `module` is writable with its size set.
    let module_name = unsafe { SymGetModuleInfoW64(process, address, &mut module) }
        .ok()
        .map(|()| {
            let n = &module.ModuleName;
            String::from_utf16_lossy(&n[..n.iter().position(|&c| c == 0).unwrap_or(n.len())])
        });

    const MAX_NAME: usize = 512;
    // SYMBOL_INFOW ends in a one-element name array; reserve room after it.
    #[repr(C)]
    struct Buffer {
        info: SYMBOL_INFOW,
        rest: [u16; MAX_NAME],
    }
    let mut buffer = Buffer {
        info: SYMBOL_INFOW {
            SizeOfStruct: size_of::<SYMBOL_INFOW>() as u32,
            MaxNameLen: MAX_NAME as u32,
            ..Default::default()
        },
        rest: [0; MAX_NAME],
    };
    let mut displacement = 0u64;
    // SAFETY: `buffer` holds MaxNameLen more characters after the header.
    let symbol =
        unsafe { SymFromAddrW(process, address, Some(&mut displacement), &mut buffer.info) }
            .ok()
            .map(|()| {
                let len = (buffer.info.NameLen as usize).min(MAX_NAME);
                // SAFETY: dbghelp wrote `len` characters starting at `Name`, inside
                // `buffer`.
                let chars = unsafe { std::slice::from_raw_parts(buffer.info.Name.as_ptr(), len) };
                String::from_utf16_lossy(chars)
            });

    match (module_name, symbol) {
        (Some(m), Some(s)) => format!("{m}!{s}+0x{displacement:x}"),
        (Some(m), None) => format!("{m}+0x{:x}", address - module.BaseOfImage),
        (None, _) => format!("0x{address:x}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_its_own_threads() {
        // SAFETY: plain calls without arguments.
        let (pid, tid) = unsafe {
            (
                GetCurrentProcessId(),
                windows::Win32::System::Threading::GetCurrentThreadId(),
            )
        };
        assert!(thread_stack(pid, tid).is_err());
    }

    #[test]
    fn walks_a_child_process_thread() {
        // A child that waits: its main thread sits in a wait inside ntdll.
        let mut child = std::process::Command::new("cmd.exe")
            .args(["/c", "pause"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(500));
        let pid = child.id();
        let tid = crate::process::ProcessSnapshotter::default()
            .threads(pid)
            .ok()
            .and_then(|t| t.first().map(|t| t.tid));
        let result = tid.map(|tid| thread_stack(pid, tid));
        let _ = child.kill();
        let _ = child.wait();
        let frames = result.expect("child has a thread").expect("stack walked");
        assert!(!frames.is_empty());
        assert!(
            frames
                .iter()
                .any(|f| f.text.to_lowercase().starts_with("ntdll")),
            "{frames:?}"
        );
    }
}
