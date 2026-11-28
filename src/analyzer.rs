//! Windows 内存分析工具 —— 底层数据采集模块
//!
//! 提供四类能力：
//!   1. `list_processes`              枚举全系统进程；
//!   2. `analyze_process_memory`      按类型 / 保护属性聚合虚拟内存区域；
//!   3. `analyze_process_modules`     枚举加载的 DLL/EXE 及映射大小；
//!   4. `analyze_process_heaps`       按已提交私有区域尺寸分桶（快速、无锁）。

use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::size_of;

use windows::Win32::Foundation::{CloseHandle, HANDLE, HMODULE};
use windows::Win32::System::Memory::{
    VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_IMAGE, MEM_MAPPED, MEM_PRIVATE,
    PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_NOACCESS,
    PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY,
};
use windows::Win32::System::ProcessStatus::{
    K32EnumProcessModules, K32GetModuleBaseNameW, K32GetModuleInformation, MODULEINFO,
};
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
};

/// 进程摘要信息。
#[derive(Clone)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub rss: u64,
    pub virtual_size: u64,
    pub exe_path: Option<String>,
}

/// 一个聚合类别，用于 Treemap 方块展示。
pub struct MemoryCategory {
    pub label: String,
    pub size: u64,
}

/// 枚举全系统进程，过滤掉 RSS 为 0 的项。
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
            exe_path: p.exe().map(|path| path.to_string_lossy().into_owned()),
        })
        .filter(|p| p.rss > 0)
        .collect()
}

/// 区域视图：按"内存类型 / 保护属性"聚合已提交的内存区域。
pub fn analyze_process_memory(pid: u32) -> Result<Vec<MemoryCategory>, String> {
    unsafe {
        let handle: HANDLE = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid)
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

/// 模块视图：枚举加载的 DLL/EXE，按 `SizeOfImage` 聚合。
pub fn analyze_process_modules(pid: u32) -> Result<Vec<MemoryCategory>, String> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid)
            .map_err(|e| format!("OpenProcess 失败: {e}"))?;

        let mut needed: u32 = 0;
        let _ = K32EnumProcessModules(handle, std::ptr::null_mut(), 0, &mut needed);
        if needed == 0 {
            let _ = CloseHandle(handle);
            return Err("无法获取模块列表（权限不足或进程已退出）".into());
        }

        let count = needed as usize / size_of::<HMODULE>();
        let mut modules = vec![HMODULE::default(); count];
        if !K32EnumProcessModules(handle, modules.as_mut_ptr(), needed, &mut needed).as_bool() {
            let _ = CloseHandle(handle);
            return Err("K32EnumProcessModules 失败".into());
        }

        let mut result = Vec::new();
        for hmod in modules {
            let mut info = MODULEINFO::default();
            if K32GetModuleInformation(handle, hmod, &mut info, size_of::<MODULEINFO>() as u32)
                .as_bool()
            {
                let mut name_buf = [0u16; 260];
                let len = K32GetModuleBaseNameW(handle, hmod, &mut name_buf);
                let name = if len > 0 {
                    String::from_utf16_lossy(&name_buf[..len as usize])
                } else {
                    format!("0x{:X}", info.lpBaseOfDll as usize)
                };
                result.push(MemoryCategory {
                    label: name,
                    size: info.SizeOfImage as u64,
                });
            }
        }

        let _ = CloseHandle(handle);
        result.sort_by(|a, b| b.size.cmp(&a.size));
        Ok(result)
    }
}

/// 私有内存分布：按目标进程已提交私有内存区域的尺寸分桶。
///
/// 相比 HeapWalk 跨进程枚举，VirtualQueryEx 是线性遍历虚拟地址空间，
/// 通常几百毫秒内完成，且不会锁定目标进程的堆，不会造成目标进程卡顿。
///
/// 粒度说明：统计的是"连续私有区域"的大小分布，而非单个堆分配块。
/// 对定位大块内存占用（如大缓冲区泄漏）依然有效。
pub fn analyze_process_heaps(pid: u32) -> Result<Vec<MemoryCategory>, String> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid)
            .map_err(|e| format!("OpenProcess 失败: {e}"))?;

        let buckets: [(u64, &str); 6] = [
            (0, "≤ 16 KB"),
            (16 * 1024, "16–256 KB"),
            (256 * 1024, "256 KB–4 MB"),
            (4 * 1024 * 1024, "4–64 MB"),
            (64 * 1024 * 1024, "64 MB–1 GB"),
            (1 * 1024 * 1024 * 1024, "> 1 GB"),
        ];
        let mut bucket_sizes = vec![0u64; buckets.len()];
        let mut address: usize = 0;
        let mut any = false;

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

            if mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE {
                any = true;
                let size = mbi.RegionSize as u64;
                for (j, (threshold, _)) in buckets.iter().enumerate() {
                    let next = buckets.get(j + 1).map(|(t, _)| *t).unwrap_or(u64::MAX);
                    if size >= *threshold && size < next {
                        bucket_sizes[j] += size;
                        break;
                    }
                }
            }

            let next = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
            if next <= address {
                break;
            }
            address = next;
        }

        let _ = CloseHandle(handle);

        if !any {
            return Err("未获取到私有内存区域（进程可能已退出或权限不足）".into());
        }

        let result: Vec<MemoryCategory> = buckets
            .iter()
            .enumerate()
            .map(|(i, (_, label))| MemoryCategory {
                label: label.to_string(),
                size: bucket_sizes[i],
            })
            .filter(|c| c.size > 0)
            .collect();

        Ok(result)
    }
}

/// 把 Windows 内存保护标志转换为简短的可读标签。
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