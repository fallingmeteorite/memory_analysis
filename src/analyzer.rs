use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::size_of;

use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Memory::{
    VirtualQueryEx, MEMORY_BASIC_INFORMATION,
    MEM_COMMIT, MEM_IMAGE, MEM_MAPPED, MEM_PRIVATE,
    PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE,
    PAGE_EXECUTE_WRITECOPY, PAGE_NOACCESS, PAGE_READONLY,
    PAGE_READWRITE, PAGE_WRITECOPY,
};
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
};

#[derive(Clone)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub rss: u64,
    pub virtual_size: u64,
    pub exe_path: Option<String>,   // ← 新增
}


pub struct MemoryCategory {
    pub label: String,
    pub size: u64,
}

pub fn list_processes() -> Vec<ProcessInfo> {
    let mut sys = sysinfo::System::new_all();
    sys.refresh_all();

    sys.processes()
        .values()
        .map(|p| ProcessInfo {
            pid: p.pid().as_u32(),
            name: p.name().to_string_lossy().into_owned(),
            rss: p.memory(),
            virtual_size: p.virtual_memory(),
            exe_path: p.exe().map(|path| path.to_string_lossy().into_owned()),   // ← 新增
        })
        .filter(|p| p.rss > 0)
        .collect()
}

pub fn analyze_process_memory(pid: u32) -> Result<Vec<MemoryCategory>, String> {
    unsafe {
        let handle: HANDLE = OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
            false,
            pid,
        )
            .map_err(|e| format!("OpenProcess 失败: {e}"))?;

        let mut categories: HashMap<String, u64> = HashMap::new();
        let mut address: usize = 0;

        loop {
            let mut mbi = MEMORY_BASIC_INFORMATION::default();
            let written = VirtualQueryEx(
                handle,
                Some(address as *const c_void),
                &mut mbi,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            );

            if written == 0 {
                break;
            }

            if mbi.State == MEM_COMMIT {
                let type_label = match mbi.Type {
                    MEM_IMAGE => "Image",
                    MEM_MAPPED => "Mapped",
                    MEM_PRIVATE => "Private",
                    _ => "Other",
                };
                let prot_label = protection_label(mbi.Protect);
                let key = format!("{} / {}", type_label, prot_label);
                *categories.entry(key).or_insert(0) += mbi.RegionSize as u64;
            }

            let next = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
            if next <= address {
                break;
            }
            address = next;
        }

        let _ = CloseHandle(handle);

        let mut result: Vec<MemoryCategory> = categories
            .into_iter()
            .map(|(label, size)| MemoryCategory { label, size })
            .collect();
        result.sort_by(|a, b| b.size.cmp(&a.size));
        Ok(result)
    }
}

fn protection_label(
    protect: windows::Win32::System::Memory::PAGE_PROTECTION_FLAGS,
) -> &'static str {
    match protect {
        PAGE_NOACCESS => "NoAccess",
        PAGE_READONLY => "R--",
        PAGE_READWRITE => "RW-",
        PAGE_WRITECOPY => "W-Copy",
        PAGE_EXECUTE => "--X",
        PAGE_EXECUTE_READ => "R-X",
        PAGE_EXECUTE_READWRITE => "RWX",
        PAGE_EXECUTE_WRITECOPY => "WX-Copy",
        _ => "Unknown",
    }
}