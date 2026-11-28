//! Windows 内存分析工具 —— 应用状态与视图逻辑模块
//!
//! 维护 UI 的全部可变状态：视图、主题、进程列表、选中进程、
//! 三类分析缓存、Treemap 树、最近一次错误。
//!
//! 所有与 Windows API 的直接交互都委托给 `analyzer` 模块。

use crate::analyzer::{self, MemoryCategory, ProcessInfo};

// 主题

/// UI 主题。
#[derive(Clone, Copy, PartialEq)]
pub enum Theme {
    Dark,
    Light,
}

impl Theme {
    pub fn toggled(self) -> Self {
        match self {
            Theme::Dark => Theme::Light,
            Theme::Light => Theme::Dark,
        }
    }
}

// 视图枚举

/// 当前 UI 展示的视图类型。
#[derive(Clone, Copy, PartialEq)]
pub enum View {
    System,
    ProcessRegions,
    ProcessModules,
    ProcessHeaps,
}

impl View {
    pub fn is_process_view(self) -> bool {
        matches!(
            self,
            View::ProcessRegions | View::ProcessModules | View::ProcessHeaps
        )
    }
}

// Treemap 树节点

/// Treemap 渲染用的树节点。
pub struct TreeNode {
    pub label: String,
    pub weight: f64,
    pub children: Vec<TreeNode>,
}

impl TreeNode {
    pub fn leaf(label: impl Into<String>, weight: f64) -> Self {
        Self {
            label: label.into(),
            weight,
            children: vec![],
        }
    }

    pub fn with_children(label: impl Into<String>, children: Vec<TreeNode>) -> Self {
        let weight = children.iter().map(|c| c.weight).sum();
        Self {
            label: label.into(),
            weight,
            children,
        }
    }
}

// 应用状态

/// 应用的全部可变状态。
pub struct AppState {
    pub view: View,
    pub theme: Theme,
    pub processes: Vec<ProcessInfo>,
    pub selected_pid: Option<u32>,
    pub selected_process_name: String,
    pub selected_process_info: Option<ProcessInfo>,
    pub memory_categories: Vec<MemoryCategory>,
    pub module_categories: Vec<MemoryCategory>,
    pub heap_categories: Vec<MemoryCategory>,
    pub tree_root: TreeNode,
    pub last_error: Option<String>,
}

impl AppState {
    pub fn new() -> Self {
        let processes = analyzer::list_processes();
        let tree_root = build_system_tree(&processes);
        Self {
            view: View::System,
            theme: Theme::Dark,
            processes,
            selected_pid: None,
            selected_process_name: String::new(),
            selected_process_info: None,
            memory_categories: vec![],
            module_categories: vec![],
            heap_categories: vec![],
            tree_root,
            last_error: None,
        }
    }

    pub fn refresh_processes(&mut self) {
        self.processes = analyzer::list_processes();
        self.reset_to_system();
    }

    fn reset_to_system(&mut self) {
        self.view = View::System;
        self.selected_pid = None;
        self.selected_process_name.clear();
        self.selected_process_info = None;
        self.memory_categories.clear();
        self.module_categories.clear();
        self.heap_categories.clear();
        self.tree_root = build_system_tree(&self.processes);
        self.last_error = None;
    }

    /// 选中一个进程：加载区域分析，并自动预加载模块列表。
    pub fn select_process(&mut self, pid: u32, name: &str) {
        self.selected_pid = Some(pid);
        self.selected_process_name = name.to_string();
        self.selected_process_info = self.processes.iter().find(|p| p.pid == pid).cloned();
        self.module_categories.clear();
        self.heap_categories.clear();

        match analyzer::analyze_process_memory(pid) {
            Ok(cats) => {
                self.memory_categories = cats;
                self.tree_root =
                    build_tree(&format!("{} — 区域", name), &self.memory_categories);
                self.view = View::ProcessRegions;
                self.last_error = None;

                match analyzer::analyze_process_modules(pid) {
                    Ok(cats) => {
                        self.module_categories = cats;
                    }
                    Err(e) => {
                        self.module_categories.clear();
                        self.last_error = Some(format!("模块枚举失败: {e}"));
                    }
                }
            }
            Err(e) => {
                self.last_error = Some(format!("分析进程 {pid} 失败: {e}"));
                eprintln!("{:?}", self.last_error);
            }
        }
    }

    /// 切换到模块视图，重新枚举当前进程加载的模块。
    pub fn analyze_modules(&mut self) {
        if let Some(pid) = self.selected_pid {
            match analyzer::analyze_process_modules(pid) {
                Ok(cats) => {
                    self.module_categories = cats;
                    self.tree_root = build_tree(
                        &format!("{} — 模块", self.selected_process_name),
                        &self.module_categories,
                    );
                    self.view = View::ProcessModules;
                    self.last_error = None;
                }
                Err(e) => self.last_error = Some(e),
            }
        }
    }

    /// 切换到私有内存分布视图，按已提交私有区域尺寸分桶。
    ///
    /// 基于 VirtualQueryEx 线性遍历，通常几百毫秒内完成，同步调用即可。
    pub fn analyze_heaps(&mut self) {
        if let Some(pid) = self.selected_pid {
            match analyzer::analyze_process_heaps(pid) {
                Ok(cats) => {
                    self.heap_categories = cats;
                    self.tree_root = build_tree(
                        &format!("{} — 私有内存分布", self.selected_process_name),
                        &self.heap_categories,
                    );
                    self.view = View::ProcessHeaps;
                    self.last_error = None;
                }
                Err(e) => self.last_error = Some(e),
            }
        }
    }

    /// 切回区域视图（使用已缓存的区域分析结果，不重新扫描）。
    pub fn back_to_regions(&mut self) {
        if self.selected_pid.is_some() && !self.memory_categories.is_empty() {
            self.tree_root = build_tree(
                &format!("{} — 区域", self.selected_process_name),
                &self.memory_categories,
            );
            self.view = View::ProcessRegions;
            self.last_error = None;
        }
    }

    pub fn back_to_system(&mut self) {
        self.reset_to_system();
    }
}

// 树构建辅助函数

fn build_system_tree(processes: &[ProcessInfo]) -> TreeNode {
    let children: Vec<TreeNode> = processes
        .iter()
        .filter(|p| p.rss > 0)
        .map(|p| TreeNode::leaf(format!("{} ({})", p.name, p.pid), p.rss as f64))
        .collect();
    TreeNode::with_children("系统内存", children)
}

fn build_tree(title: &str, categories: &[MemoryCategory]) -> TreeNode {
    let children: Vec<TreeNode> = categories
        .iter()
        .filter(|c| c.size > 0)
        .map(|c| TreeNode::leaf(&c.label, c.size as f64))
        .collect();
    TreeNode::with_children(title, children)
}