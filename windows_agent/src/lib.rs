use std::error::Error;
use std::fmt;

pub mod detection;
pub mod event_log;
pub mod fim;
pub mod intelligence;
pub mod report;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub parent_pid: u32,
    pub executable_name: String,
}

#[derive(Debug)]
pub enum InventoryError {
    UnsupportedPlatform,
    Platform(std::io::Error),
}

impl fmt::Display for InventoryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedPlatform => {
                formatter.write_str("process inventory is supported only on Windows")
            }
            Self::Platform(error) => write!(formatter, "Windows process inventory failed: {error}"),
        }
    }
}

impl Error for InventoryError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::UnsupportedPlatform => None,
            Self::Platform(error) => Some(error),
        }
    }
}

impl From<std::io::Error> for InventoryError {
    fn from(error: std::io::Error) -> Self {
        Self::Platform(error)
    }
}

/// Returns a point-in-time, read-only snapshot of process IDs and executable names.
///
/// The function does not open process handles or read command lines or image paths.
#[cfg(windows)]
pub fn inventory_processes() -> Result<Vec<ProcessInfo>, InventoryError> {
    use std::io;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_NO_MORE_FILES, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error().into());
    }

    struct SnapshotHandle(windows_sys::Win32::Foundation::HANDLE);

    impl SnapshotHandle {
        fn close(mut self) -> Result<(), InventoryError> {
            let handle = self.0;
            self.0 = std::ptr::null_mut();
            if unsafe { CloseHandle(handle) } == 0 {
                Err(io::Error::last_os_error().into())
            } else {
                Ok(())
            }
        }
    }

    impl Drop for SnapshotHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    fn read_snapshot(
        snapshot: windows_sys::Win32::Foundation::HANDLE,
    ) -> Result<Vec<ProcessInfo>, InventoryError> {
        let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        if unsafe { Process32FirstW(snapshot, &mut entry) } == 0 {
            let error = unsafe { GetLastError() };
            if error == ERROR_NO_MORE_FILES {
                return Ok(Vec::new());
            }
            return Err(io::Error::from_raw_os_error(error as i32).into());
        }

        let mut processes = Vec::new();
        loop {
            processes.push(ProcessInfo {
                pid: entry.th32ProcessID,
                parent_pid: entry.th32ParentProcessID,
                executable_name: decode_process_name(&entry.szExeFile),
            });

            if unsafe { Process32NextW(snapshot, &mut entry) } == 0 {
                let error = unsafe { GetLastError() };
                if error != ERROR_NO_MORE_FILES {
                    return Err(io::Error::from_raw_os_error(error as i32).into());
                }
                break;
            }
        }

        processes.sort_unstable_by_key(|process| process.pid);
        Ok(processes)
    }

    let guard = SnapshotHandle(snapshot);
    let inventory = read_snapshot(snapshot);
    let close_result = guard.close();

    match (inventory, close_result) {
        (Err(error), _) => Err(error),
        (Ok(_), Err(error)) => Err(error),
        (Ok(processes), Ok(())) => Ok(processes),
    }
}

/// Returns an explicit unsupported-platform error outside Windows.
#[cfg(not(windows))]
pub fn inventory_processes() -> Result<Vec<ProcessInfo>, InventoryError> {
    Err(InventoryError::UnsupportedPlatform)
}

#[cfg(windows)]
fn decode_process_name(wide: &[u16]) -> String {
    let end = wide
        .iter()
        .position(|character| *character == 0)
        .unwrap_or(wide.len());
    String::from_utf16_lossy(&wide[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_record_serializes_with_stable_field_names() {
        let process = ProcessInfo {
            pid: 42,
            parent_pid: 1,
            executable_name: "sample.exe".to_owned(),
        };

        assert_eq!(
            serde_json::to_string(&process).unwrap(),
            r#"{"pid":42,"parent_pid":1,"executable_name":"sample.exe"}"#
        );
    }

    #[cfg(windows)]
    #[test]
    fn process_name_decodes_utf16_until_the_first_nul() {
        assert_eq!(super::decode_process_name(&[0x41, 0x3a9, 0, 0x42]), "AΩ");
    }

    #[cfg(windows)]
    #[test]
    fn inventory_contains_the_current_process() {
        use windows_sys::Win32::System::Threading::GetCurrentProcessId;

        let current_pid = unsafe { GetCurrentProcessId() };
        let processes = inventory_processes().expect("Windows process snapshot should succeed");

        assert!(processes.iter().any(|process| process.pid == current_pid));
    }

    #[cfg(not(windows))]
    #[test]
    fn inventory_reports_unsupported_platform_explicitly() {
        assert!(matches!(
            inventory_processes(),
            Err(InventoryError::UnsupportedPlatform)
        ));
    }
}
