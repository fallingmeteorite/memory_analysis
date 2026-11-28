#![windows_subsystem = "windows"]

//! Windows 内存分析工具 —— 程序入口
//!
//! 职责：
//!   1. 启动前检查当前进程是否以管理员权限运行；
//!   2. 若未提权，则通过 UAC 重新以管理员身份启动自身；
//!   3. 以 eframe/egui 启动主窗口，交由 `ui::MemoryAnalyzerApp` 接管。

mod analyzer;
mod logic;
mod ui;

use windows::core::{HSTRING, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND};
use windows::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

/// 判断当前进程是否已获得管理员（提权）权限。
fn is_elevated() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }

        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
            .is_ok();

        let _ = CloseHandle(token);

        ok && elevation.TokenIsElevated != 0
    }
}

/// 通过 UAC 以管理员身份重新启动当前可执行文件。
fn relaunch_as_admin() -> bool {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(_) => return false,
    };

    let file_str = exe.to_string_lossy().to_string();
    let op = HSTRING::from("runas");
    let file = HSTRING::from(file_str);

    unsafe {
        let ret = ShellExecuteW(
            HWND::default(),
            &op,
            &file,
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        );
        (ret.0 as isize) >= 32
    }
}

fn main() -> eframe::Result<()> {
    if !is_elevated() {
        if relaunch_as_admin() {
            return Ok(());
        }
        eprintln!("警告: 未获取管理员权限，部分进程可能无法分析");
    }

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1360.0, 840.0])
            .with_min_inner_size([900.0, 600.0])
            .with_title("Windows Memory Analyzer"),
        ..Default::default()
    };

    eframe::run_native(
        "mem_analyzer",
        options,
        Box::new(|cc| Ok(Box::new(ui::MemoryAnalyzerApp::new(cc)))),
    )
}