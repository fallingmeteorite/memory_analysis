use crate::analyzer::{self, MemoryCategory, ProcessInfo};

#[derive(Clone, Copy, PartialEq)]
pub enum View {
    System,
    Process,
}

pub struct TreeNode {
    pub label: String,
    pub weight: f64,
    pub children: Vec<TreeNode>,
}

impl TreeNode {
    pub fn leaf(label: impl Into<String>, weight: f64) -> Self {
        Self { label: label.into(), weight, children: vec![] }
    }
    pub fn with_children(label: impl Into<String>, children: Vec<TreeNode>) -> Self {
        let weight = children.iter().map(|c| c.weight).sum();
        Self { label: label.into(), weight, children }
    }
}

pub struct AppState {
    pub view: View,
    pub processes: Vec<ProcessInfo>,
    pub selected_pid: Option<u32>,
    pub selected_process_name: String,
    pub selected_process_info: Option<ProcessInfo>,   // ← 新增
    pub memory_categories: Vec<MemoryCategory>,
    pub tree_root: TreeNode,
    pub last_error: Option<String>,
}

impl AppState {
    pub fn new() -> Self {
        let processes = analyzer::list_processes();
        let tree_root = build_system_tree(&processes);
        Self {
            view: View::System,
            processes,
            selected_pid: None,
            selected_process_name: String::new(),
            selected_process_info: None,
            memory_categories: vec![],
            tree_root,
            last_error: None,
        }
    }

    pub fn refresh_processes(&mut self) {
        self.processes = analyzer::list_processes();
        self.view = View::System;
        self.selected_pid = None;
        self.selected_process_name.clear();
        self.selected_process_info = None;
        self.memory_categories.clear();
        self.tree_root = build_system_tree(&self.processes);
        self.last_error = None;
    }

    pub fn select_process(&mut self, pid: u32, name: &str) {
        self.selected_pid = Some(pid);
        self.selected_process_name = name.to_string();
        // 保存进程详情（从进程列表里 clone 一份）
        self.selected_process_info = self.processes.iter().find(|p| p.pid == pid).cloned();

        match analyzer::analyze_process_memory(pid) {
            Ok(categories) => {
                self.memory_categories = categories;
                self.tree_root = build_process_tree(name, &self.memory_categories);
                self.view = View::Process;
                self.last_error = None;
            }
            Err(e) => {
                eprintln!("分析进程 {pid} 失败: {e}");
                self.last_error = Some(format!("分析进程 {pid} 失败: {e}"));
            }
        }
    }

    pub fn back_to_system(&mut self) {
        self.view = View::System;
        self.selected_pid = None;
        self.selected_process_name.clear();
        self.selected_process_info = None;
        self.memory_categories.clear();
        self.tree_root = build_system_tree(&self.processes);
        self.last_error = None;
    }
}

fn build_system_tree(processes: &[ProcessInfo]) -> TreeNode {
    let children: Vec<TreeNode> = processes
        .iter()
        .filter(|p| p.rss > 0)
        .map(|p| TreeNode::leaf(format!("{} ({})", p.name, p.pid), p.rss as f64))
        .collect();
    TreeNode::with_children("系统内存", children)
}

fn build_process_tree(name: &str, categories: &[MemoryCategory]) -> TreeNode {
    let children: Vec<TreeNode> = categories
        .iter()
        .filter(|c| c.size > 0)
        .map(|c| TreeNode::leaf(&c.label, c.size as f64))
        .collect();
    TreeNode::with_children(format!("{name} 内存区域"), children)
}