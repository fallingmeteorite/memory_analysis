//! Windows 内存分析工具 —— UI 层
//!
//! 布局：
//!   - 顶部工具栏：刷新、返回、三个视图切换按钮、主题切换；
//!   - 右侧详情面板：只显示"当前视图"对应的一页内容；
//!   - 中央 Treemap：与右侧页面同步切换。

use eframe::egui;
use egui::{
    Color32, FontId, Pos2, Rect, RichText, Sense, Stroke, TextStyle, Vec2,
};

use crate::logic::{AppState, Theme, TreeNode, View};

const MAX_BLOCKS: usize = 50;

/// 主题调色板。
#[derive(Clone, Copy)]
struct Palette {
    bg_dark: Color32,
    bg_panel: Color32,
    bg_card: Color32,
    accent: Color32,
    text_primary: Color32,
    text_secondary: Color32,
    text_error: Color32,
    border_subtle: Color32,
}

impl Theme {
    fn palette(self) -> Palette {
        match self {
            Theme::Dark => Palette {
                bg_dark: Color32::from_rgb(24, 26, 31),
                bg_panel: Color32::from_rgb(32, 35, 42),
                bg_card: Color32::from_rgb(40, 44, 52),
                accent: Color32::from_rgb(86, 156, 214),
                text_primary: Color32::from_rgb(230, 232, 236),
                text_secondary: Color32::from_rgb(160, 166, 176),
                text_error: Color32::from_rgb(240, 120, 120),
                border_subtle: Color32::from_rgb(55, 60, 70),
            },
            Theme::Light => Palette {
                bg_dark: Color32::from_rgb(245, 246, 248),
                bg_panel: Color32::from_rgb(250, 251, 252),
                bg_card: Color32::from_rgb(238, 240, 243),
                accent: Color32::from_rgb(0, 120, 212),
                text_primary: Color32::from_rgb(30, 32, 36),
                text_secondary: Color32::from_rgb(100, 105, 115),
                text_error: Color32::from_rgb(200, 50, 50),
                border_subtle: Color32::from_rgb(200, 204, 210),
            },
        }
    }
}

#[derive(Default, PartialEq)]
enum DetailAction {
    #[default]
    None,
    RetryModules,
}

pub struct MemoryAnalyzerApp {
    state: AppState,
    hovered: Option<String>,
}

impl MemoryAnalyzerApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let state = AppState::new();
        setup_fonts(&cc.egui_ctx);
        setup_style(&cc.egui_ctx, state.theme);
        Self {
            state,
            hovered: None,
        }
    }

    fn palette(&self) -> Palette {
        self.state.theme.palette()
    }

    fn draw_detail_panel(&self, ui: &mut egui::Ui) -> DetailAction {
        let mut action = DetailAction::None;
        let p = self.palette();

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.add_space(12.0);

                ui.label(
                    RichText::new(&self.state.selected_process_name)
                        .size(20.0)
                        .strong()
                        .color(p.text_primary),
                );
                ui.add_space(2.0);
                ui.label(RichText::new("进程详情").size(12.0).color(p.text_secondary));
                ui.add_space(10.0);

                draw_card(ui, p, |ui| {
                    if let Some(info) = &self.state.selected_process_info {
                        draw_kv(ui, p, "PID", &info.pid.to_string(), "进程唯一标识符");
                        draw_kv(
                            ui,
                            p,
                            "物理内存 (RSS)",
                            &format_bytes(info.rss),
                            "常驻集大小：进程当前实际占用的物理内存",
                        );
                        draw_kv(
                            ui,
                            p,
                            "虚拟内存",
                            &format_bytes(info.virtual_size),
                            "进程虚拟地址空间中已保留的总大小",
                        );
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new("可执行文件路径")
                                .size(13.0)
                                .strong()
                                .color(p.text_primary),
                        );
                        ui.add_space(2.0);
                        if let Some(path) = &info.exe_path {
                            ui.label(
                                RichText::new(path)
                                    .size(12.0)
                                    .monospace()
                                    .color(p.text_secondary),
                            )
                                .on_hover_text("该进程可执行文件的完整路径");
                        } else {
                            ui.label(
                                RichText::new("(无法获取，可能为系统进程或无权限)")
                                    .size(12.0)
                                    .italics()
                                    .color(p.text_secondary),
                            )
                                .on_hover_text("系统进程 / 受保护进程 / 权限不足时无法读取 exe 路径");
                        }
                    } else {
                        ui.label(
                            RichText::new("(进程信息不可用)")
                                .size(12.0)
                                .italics()
                                .color(p.text_secondary),
                        );
                    }
                });

                ui.add_space(12.0);

                match self.state.view {
                    View::ProcessRegions => {
                        draw_card(ui, p, |ui| self.draw_regions_page(ui, p));
                    }
                    View::ProcessModules => {
                        let retry =
                            draw_card_with_retry(ui, p, |ui| self.draw_modules_page(ui, p));
                        if retry {
                            action = DetailAction::RetryModules;
                        }
                    }
                    View::ProcessHeaps => {
                        draw_card(ui, p, |ui| self.draw_heaps_page(ui, p));
                    }
                    View::System => {}
                }

                if let Some(err) = &self.state.last_error {
                    ui.add_space(12.0);
                    ui.label(RichText::new(err).size(12.0).color(p.text_error))
                        .on_hover_text("最近一次分析失败的完整原因");
                }

                ui.add_space(12.0);
            });

        action
    }

    fn draw_regions_page(&self, ui: &mut egui::Ui, p: Palette) {
        section_title(ui, p, "内存区域明细", "按内存类型与保护属性聚合");

        let total: u64 = self.state.memory_categories.iter().map(|c| c.size).sum();
        if self.state.memory_categories.is_empty() {
            empty_hint(ui, p, "(无数据)");
            return;
        }

        for cat in &self.state.memory_categories {
            let pct = if total > 0 {
                cat.size as f64 / total as f64 * 100.0
            } else {
                0.0
            };
            draw_metric_row(ui, p, &cat.label, cat.size, pct, "已提交区域");
        }
    }

    fn draw_modules_page(&self, ui: &mut egui::Ui, p: Palette) -> bool {
        let mut retry = false;

        ui.horizontal(|ui| {
            section_title_inline(ui, p, "加载的模块", "按 SizeOfImage 降序");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add(egui::Button::new(RichText::new("重试").size(12.0)))
                    .on_hover_text("重新枚举该进程的模块列表（需要管理员权限）")
                    .clicked()
                {
                    retry = true;
                }
            });
        });
        ui.add_space(4.0);

        if self.state.module_categories.is_empty() {
            empty_hint(ui, p, "(未获取到模块列表，可能权限不足)");
            return retry;
        }

        let total: u64 = self.state.module_categories.iter().map(|c| c.size).sum();
        for cat in &self.state.module_categories {
            let pct = if total > 0 {
                cat.size as f64 / total as f64 * 100.0
            } else {
                0.0
            };
            draw_metric_row(ui, p, &cat.label, cat.size, pct, "模块总映射");
        }

        retry
    }

    fn draw_heaps_page(&self, ui: &mut egui::Ui, p: Palette) {
        section_title(ui, p, "私有内存分布", "按已提交私有区域尺寸分桶");
        ui.label(
            RichText::new("注：统计的是连续私有区域的大小，非单个堆分配块")
                .size(11.0)
                .italics()
                .color(p.text_secondary),
        )
            .on_hover_text("基于 VirtualQueryEx 线性遍历，快速且不锁定目标进程的堆");
        ui.add_space(6.0);

        let total: u64 = self.state.heap_categories.iter().map(|c| c.size).sum();
        if self.state.heap_categories.is_empty() {
            empty_hint(ui, p, "(无数据)");
            return;
        }

        for cat in &self.state.heap_categories {
            let pct = if total > 0 {
                cat.size as f64 / total as f64 * 100.0
            } else {
                0.0
            };
            draw_metric_row(ui, p, &cat.label, cat.size, pct, "私有内存总量");
        }
    }
}

impl eframe::App for MemoryAnalyzerApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let p = self.palette();

        egui::TopBottomPanel::top("toolbar")
            .frame(
                egui::Frame::none()
                    .fill(p.bg_panel)
                    .inner_margin(egui::Margin::symmetric(12.0, 8.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new("刷新").size(13.0).color(p.text_primary),
                            )
                                .min_size(Vec2::new(60.0, 26.0)),
                        )
                        .on_hover_text("重新枚举系统进程并回到系统总览")
                        .clicked()
                    {
                        self.state.refresh_processes();
                        self.hovered = None;
                    }

                    if self.state.view.is_process_view() {
                        ui.add_space(6.0);
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new("返回").size(13.0).color(p.text_primary),
                                )
                                    .min_size(Vec2::new(60.0, 26.0)),
                            )
                            .on_hover_text("返回所有进程的全局视图")
                            .clicked()
                        {
                            self.state.back_to_system();
                            self.hovered = None;
                        }

                        ui.add_space(12.0);
                        ui.separator();
                        ui.add_space(12.0);

                        ui.label(
                            RichText::new(format!(
                                "进程：{}",
                                self.state.selected_process_name
                            ))
                                .size(13.0)
                                .color(p.text_secondary),
                        )
                            .on_hover_text("当前正在分析的进程名");

                        ui.add_space(12.0);
                        ui.separator();
                        ui.add_space(12.0);

                        if tab_button(
                            ui,
                            p,
                            "区域",
                            self.state.view == View::ProcessRegions,
                            "第 1 页：按内存类型 / 保护属性聚合",
                        ) {
                            self.state.back_to_regions();
                        }
                        if tab_button(
                            ui,
                            p,
                            "模块",
                            self.state.view == View::ProcessModules,
                            "第 2 页：按加载的 DLL/EXE 模块聚合",
                        ) {
                            self.state.analyze_modules();
                        }
                        if tab_button(
                            ui,
                            p,
                            "私有内存",
                            self.state.view == View::ProcessHeaps,
                            "第 3 页：按私有区域尺寸分桶，快速返回",
                        ) {
                            self.state.analyze_heaps();
                        }
                    } else {
                        ui.add_space(12.0);
                        ui.label(
                            RichText::new(format!(
                                "共 {} 个进程",
                                self.state.processes.len()
                            ))
                                .size(13.0)
                                .color(p.text_secondary),
                        )
                            .on_hover_text("当前枚举到的进程总数（RSS > 0）");
                    }

                    ui.with_layout(
                        egui::Layout::right_to_left(egui::Align::Center),
                        |ui| {
                            if let Some(err) = &self.state.last_error {
                                ui.label(
                                    RichText::new(err).size(12.0).color(p.text_error),
                                )
                                    .on_hover_text("最近一次分析失败的完整原因");
                            } else {
                                ui.label(
                                    RichText::new("悬停方块查看详情")
                                        .size(12.0)
                                        .color(p.text_secondary),
                                )
                                    .on_hover_text(
                                        "把鼠标移到方块上可查看名称、大小和占比",
                                    );
                            }

                            ui.add_space(8.0);
                            let theme_label = match self.state.theme {
                                Theme::Dark => "亮色主题",
                                Theme::Light => "暗色主题",
                            };
                            if ui
                                .add(egui::Button::new(
                                    RichText::new(theme_label)
                                        .size(12.0)
                                        .color(p.text_primary),
                                ))
                                .on_hover_text("在暗色 / 亮色主题之间切换")
                                .clicked()
                            {
                                self.state.theme = self.state.theme.toggled();
                                setup_style(ctx, self.state.theme);
                            }
                        },
                    );
                });
            });

        if self.state.view.is_process_view() {
            let mut action = DetailAction::None;
            egui::SidePanel::right("process_detail")
                .resizable(true)
                .default_width(380.0)
                .min_width(300.0)
                .max_width(680.0)
                .frame(
                    egui::Frame::none()
                        .fill(p.bg_panel)
                        .inner_margin(egui::Margin::symmetric(12.0, 8.0)),
                )
                .show(ctx, |ui| {
                    action = self.draw_detail_panel(ui);
                });
            if action == DetailAction::RetryModules {
                self.state.analyze_modules();
            }
        }

        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(p.bg_dark))
            .show(ctx, |ui| {
                let rect = ui.available_rect_before_wrap();
                if rect.width() < 20.0 || rect.height() < 20.0 {
                    return;
                }

                let painter = ui.painter_at(rect);

                let mut clicked: Option<(u32, String)> = None;
                let mut hovered_label: Option<String> = None;

                {
                    let root = &self.state.tree_root;
                    if root.children.is_empty() {
                        let msg = if self.state.last_error.is_some() {
                            "分析失败，请查看工具栏或右侧错误信息"
                        } else {
                            "暂无数据"
                        };
                        painter.text(
                            rect.center(),
                            egui::Align2::CENTER_CENTER,
                            msg,
                            FontId::proportional(15.0),
                            p.text_secondary,
                        );
                        self.hovered = None;
                        return;
                    }

                    let display_children = prepare_display_children(&root.children);
                    let weights: Vec<f64> = display_children
                        .iter()
                        .map(|c| c.weight.max(0.0))
                        .collect();
                    let total_weight: f64 = weights.iter().sum();
                    let block_rects = squarify(&weights, rect.shrink(6.0));

                    for (i, block_rect) in block_rects.iter().enumerate() {
                        if block_rect.width() < 2.0 || block_rect.height() < 2.0 {
                            continue;
                        }
                        let child = &display_children[i];
                        let (fill, text_color) =
                            block_color(self.state.theme, i, child.weight, &display_children);

                        painter.rect_filled(*block_rect, 4.0_f32, fill);
                        painter.rect_stroke(
                            *block_rect,
                            4.0_f32,
                            Stroke::new(1.0_f32, p.border_subtle),
                        );

                        draw_block_text(&painter, block_rect, child, text_color);

                        let resp = ui.interact(
                            *block_rect,
                            egui::Id::new(("treemap_block", i)),
                            Sense::click(),
                        );

                        if resp.hovered() {
                            hovered_label = Some(child.label.clone());
                            painter.rect_stroke(
                                *block_rect,
                                4.0_f32,
                                Stroke::new(2.0_f32, Color32::WHITE),
                            );
                        }

                        if resp.clicked() && self.state.view == View::System {
                            if let Some(pid) = parse_pid_from_label(&child.label) {
                                let name = child
                                    .label
                                    .split(" (")
                                    .next()
                                    .unwrap_or("unknown")
                                    .to_string();
                                clicked = Some((pid, name));
                            }
                        }

                        let pct = if total_weight > 0.0 {
                            child.weight / total_weight * 100.0
                        } else {
                            0.0
                        };

                        let hover_text = if self.state.view == View::System {
                            format!(
                                "{}\n{}  ({:.1}%)\n点击进入进程详情",
                                child.label,
                                format_bytes(child.weight as u64),
                                pct
                            )
                        } else {
                            format!(
                                "{}\n{}  ({:.1}%)",
                                child.label,
                                format_bytes(child.weight as u64),
                                pct
                            )
                        };
                        resp.on_hover_text(hover_text);
                    }
                }

                self.hovered = hovered_label;

                if let Some((pid, name)) = clicked {
                    self.state.select_process(pid, &name);
                }
            });
    }
}

// 通用小部件

fn draw_card(ui: &mut egui::Ui, p: Palette, content: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::none()
        .fill(p.bg_card)
        .rounding(egui::Rounding::same(6.0))
        .inner_margin(egui::Margin::symmetric(12.0, 10.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            content(ui);
        });
}

fn draw_card_with_retry<T>(
    ui: &mut egui::Ui,
    p: Palette,
    content: impl FnOnce(&mut egui::Ui) -> T,
) -> T {
    egui::Frame::none()
        .fill(p.bg_card)
        .rounding(egui::Rounding::same(6.0))
        .inner_margin(egui::Margin::symmetric(12.0, 10.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            content(ui)
        })
        .inner
}

fn draw_kv(ui: &mut egui::Ui, p: Palette, key: &str, value: &str, hover: &str) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(key).size(12.0).color(p.text_secondary));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(
                RichText::new(value)
                    .size(12.0)
                    .monospace()
                    .color(p.text_primary),
            );
        });
    })
        .response
        .on_hover_text(hover);
}

fn section_title(ui: &mut egui::Ui, p: Palette, title: &str, subtitle: &str) {
    ui.label(RichText::new(title).size(14.0).strong().color(p.text_primary));
    ui.label(RichText::new(subtitle).size(11.0).color(p.text_secondary));
    ui.add_space(6.0);
}

fn section_title_inline(ui: &mut egui::Ui, p: Palette, title: &str, subtitle: &str) {
    ui.label(RichText::new(title).size(14.0).strong().color(p.text_primary))
        .on_hover_text(subtitle);
}

fn empty_hint(ui: &mut egui::Ui, p: Palette, msg: &str) {
    ui.label(RichText::new(msg).size(12.0).italics().color(p.text_secondary));
}

fn draw_metric_row(
    ui: &mut egui::Ui,
    p: Palette,
    label: &str,
    size: u64,
    pct: f64,
    total_hint: &str,
) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(label).size(12.0).color(p.text_primary));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(
                RichText::new(format!("{:.1}%", pct))
                    .size(11.0)
                    .color(p.text_secondary),
            );
            ui.add_space(6.0);
            ui.label(
                RichText::new(format_bytes(size))
                    .size(12.0)
                    .monospace()
                    .color(p.text_primary),
            );
        });
    })
        .response
        .on_hover_text(format!(
            "{}：{}，占{}的 {:.1}%",
            label,
            format_bytes(size),
            total_hint,
            pct
        ));

    let bar_height = 4.0;
    let (bar_rect, _) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), bar_height), Sense::hover());
    ui.painter().rect_filled(bar_rect, 2.0_f32, p.bg_panel);
    let fill_width = (bar_rect.width() as f64 * (pct / 100.0).clamp(0.0, 1.0)) as f32;
    let fill_rect = Rect::from_min_size(bar_rect.left_top(), Vec2::new(fill_width, bar_height));
    ui.painter().rect_filled(fill_rect, 2.0_f32, p.accent);

    ui.add_space(4.0);
}

fn tab_button(
    ui: &mut egui::Ui,
    p: Palette,
    label: &str,
    active: bool,
    hover: &str,
) -> bool {
    let text = RichText::new(label).size(13.0);
    let button = if active {
        egui::Button::new(text.color(Color32::WHITE))
            .fill(p.accent)
            .rounding(egui::Rounding::same(4.0))
            .min_size(Vec2::new(70.0, 26.0))
    } else {
        egui::Button::new(text.color(p.text_secondary))
            .fill(Color32::TRANSPARENT)
            .rounding(egui::Rounding::same(4.0))
            .min_size(Vec2::new(70.0, 26.0))
    };
    ui.add(button).on_hover_text(hover).clicked()
}

fn draw_block_text(
    painter: &egui::Painter,
    block_rect: &Rect,
    child: &TreeNode,
    text_color: Color32,
) {
    let font_size = 13.0;
    let pad = 8.0;
    let padded = block_rect.shrink(pad);
    if padded.width() <= 12.0 || padded.height() <= 10.0 {
        return;
    }

    let font = FontId::proportional(font_size);
    let size_font = FontId::proportional(11.0);
    let size_color = text_color.gamma_multiply(0.7);

    let galley =
        painter.layout(child.label.clone(), font.clone(), text_color, padded.width());
    let size_text = format_bytes(child.weight as u64);
    let size_galley = painter.layout_no_wrap(size_text, size_font, size_color);
    let need_size_row =
        padded.height() >= galley.size().y + size_galley.size().y + 4.0;

    if galley.size().y <= padded.height() {
        let h = galley.size().y;
        painter.galley(padded.left_top(), galley, text_color);
        if need_size_row {
            painter.galley(
                padded.left_top() + Vec2::new(0.0, h + 4.0),
                size_galley,
                size_color,
            );
        }
        return;
    }

    let line_height = font_size + 3.0;
    let max_lines = ((padded.height() / line_height).floor() as usize).max(1);

    let mut lines: Vec<String> = Vec::new();
    let mut current = String::new();
    for ch in child.label.chars() {
        let test = format!("{}{}", current, ch);
        let w = painter
            .layout_no_wrap(test.clone(), font.clone(), text_color)
            .size()
            .x;
        if w > padded.width() && !current.is_empty() {
            lines.push(current);
            current = ch.to_string();
            if lines.len() >= max_lines {
                break;
            }
        } else {
            current = test;
        }
    }
    if lines.len() < max_lines && !current.is_empty() {
        lines.push(current);
    }

    let mut y = padded.top();
    for (li, line) in lines.iter().enumerate() {
        let is_last = li == lines.len() - 1 && lines.len() >= max_lines;
        let display = if is_last && line.chars().count() < child.label.chars().count() {
            let mut s = line.clone();
            while !s.is_empty() {
                let test = format!("{}…", s);
                let w = painter
                    .layout_no_wrap(test.clone(), font.clone(), text_color)
                    .size()
                    .x;
                if w <= padded.width() {
                    break;
                }
                s.pop();
            }
            format!("{}…", s)
        } else {
            line.clone()
        };
        painter.text(
            Pos2::new(padded.left(), y),
            egui::Align2::LEFT_TOP,
            display,
            font.clone(),
            text_color,
        );
        y += line_height;
    }
}

// 字体与样式

fn setup_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();

    let candidates = [
        "C:\\Windows\\Fonts\\simhei.ttf",
        "C:\\Windows\\Fonts\\msyh.ttc",
        "C:\\Windows\\Fonts\\msyh.ttf",
        "C:\\Windows\\Fonts\\Deng.ttf",
        "C:\\Windows\\Fonts\\simsun.ttc",
    ];

    for path in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert("chinese".to_owned(), egui::FontData::from_owned(bytes));
            fonts
                .families
                .entry(egui::FontFamily::Proportional)
                .or_default()
                .push("chinese".to_owned());
            fonts
                .families
                .entry(egui::FontFamily::Monospace)
                .or_default()
                .push("chinese".to_owned());
            break;
        }
    }

    ctx.set_fonts(fonts);
}

fn setup_style(ctx: &egui::Context, theme: Theme) {
    let p = theme.palette();
    let mut style = (*ctx.style()).clone();

    style.text_styles = [
        (TextStyle::Heading, FontId::proportional(18.0)),
        (TextStyle::Body, FontId::proportional(14.0)),
        (TextStyle::Monospace, FontId::monospace(13.0)),
        (TextStyle::Button, FontId::proportional(13.0)),
        (TextStyle::Small, FontId::proportional(12.0)),
    ]
        .into();

    style.visuals = match theme {
        Theme::Dark => egui::Visuals::dark(),
        Theme::Light => egui::Visuals::light(),
    };
    style.visuals.panel_fill = p.bg_panel;
    style.visuals.window_fill = p.bg_panel;
    style.visuals.extreme_bg_color = p.bg_dark;
    style.visuals.faint_bg_color = p.bg_card;
    style.visuals.override_text_color = Some(p.text_primary);

    style.spacing.item_spacing = Vec2::new(8.0, 6.0);
    style.spacing.button_padding = Vec2::new(10.0, 4.0);
    style.spacing.interact_size.y = 26.0;

    ctx.set_style(style);
}

// 辅助函数

fn prepare_display_children(children: &[TreeNode]) -> Vec<TreeNode> {
    if children.len() <= MAX_BLOCKS {
        return children
            .iter()
            .map(|c| TreeNode {
                label: c.label.clone(),
                weight: c.weight,
                children: Vec::new(),
            })
            .collect();
    }

    let mut sorted: Vec<&TreeNode> = children.iter().collect();
    sorted.sort_by(|a, b| {
        b.weight
            .partial_cmp(&a.weight)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    let mut result: Vec<TreeNode> = sorted
        .iter()
        .take(MAX_BLOCKS - 1)
        .map(|c| TreeNode {
            label: c.label.clone(),
            weight: c.weight,
            children: Vec::new(),
        })
        .collect();

    let other_weight: f64 = sorted
        .iter()
        .skip(MAX_BLOCKS - 1)
        .map(|c| c.weight)
        .sum();
    let other_count = sorted.len() - (MAX_BLOCKS - 1);

    if other_count > 0 && other_weight > 0.0 {
        result.push(TreeNode::leaf(
            format!("其他 ({} 项)", other_count),
            other_weight,
        ));
    }
    result
}

fn squarify(weights: &[f64], rect: Rect) -> Vec<Rect> {
    let n = weights.len();
    let mut result = vec![Rect::NOTHING; n];
    if n == 0 {
        return result;
    }
    let total: f64 = weights.iter().sum();
    if total <= 0.0 {
        return result;
    }

    let mut order: Vec<(usize, f64)> = weights.iter().cloned().enumerate().collect();
    order.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));

    let scale = (rect.width() as f64) * (rect.height() as f64) / total;
    let areas: Vec<f64> = order.iter().map(|(_, w)| w * scale).collect();

    let mut remaining = rect;
    let mut idx = 0;

    while idx < order.len() && remaining.width() > 0.5 && remaining.height() > 0.5 {
        let short = remaining.width().min(remaining.height()) as f64;

        let mut row_end = idx + 1;
        let mut cur_worst = worst_ratio(&areas[idx..row_end], short);
        while row_end < order.len() {
            let cand = worst_ratio(&areas[idx..=row_end], short);
            if cand >= cur_worst {
                break;
            }
            cur_worst = cand;
            row_end += 1;
        }

        let row_area: f64 = areas[idx..row_end].iter().sum();
        if row_area <= 0.0 {
            idx = row_end;
            continue;
        }

        if remaining.width() >= remaining.height() {
            let strip_width = row_area / remaining.height() as f64;
            let mut y = remaining.top();
            for k in idx..row_end {
                let h = areas[k] / strip_width;
                result[order[k].0] = Rect::from_min_size(
                    Pos2::new(remaining.left(), y),
                    Vec2::new(strip_width as f32, h as f32),
                );
                y += h as f32;
            }
            remaining = Rect::from_min_size(
                Pos2::new(remaining.left() + strip_width as f32, remaining.top()),
                Vec2::new(
                    (remaining.width() - strip_width as f32).max(0.0),
                    remaining.height(),
                ),
            );
        } else {
            let strip_height = row_area / remaining.width() as f64;
            let mut x = remaining.left();
            for k in idx..row_end {
                let w = areas[k] / strip_height;
                result[order[k].0] = Rect::from_min_size(
                    Pos2::new(x, remaining.top()),
                    Vec2::new(w as f32, strip_height as f32),
                );
                x += w as f32;
            }
            remaining = Rect::from_min_size(
                Pos2::new(remaining.left(), remaining.top() + strip_height as f32),
                Vec2::new(
                    remaining.width(),
                    (remaining.height() - strip_height as f32).max(0.0),
                ),
            );
        }

        idx = row_end;
    }

    result
}

fn worst_ratio(areas: &[f64], w: f64) -> f64 {
    if areas.is_empty() || w <= 0.0 {
        return f64::INFINITY;
    }
    let s: f64 = areas.iter().sum();
    if s <= 0.0 {
        return f64::INFINITY;
    }
    let r_max = areas.iter().cloned().fold(0.0_f64, f64::max);
    let r_min = areas.iter().cloned().fold(f64::INFINITY, f64::min);
    if r_min <= 0.0 {
        return f64::INFINITY;
    }
    (w * w * r_max / (s * s)).max(s * s / (w * w * r_min))
}

fn block_color(
    theme: Theme,
    index: usize,
    weight: f64,
    siblings: &[TreeNode],
) -> (Color32, Color32) {
    let max = siblings.iter().map(|c| c.weight).fold(0.0, f64::max);
    let min = siblings
        .iter()
        .filter(|c| c.weight > 0.0)
        .map(|c| c.weight)
        .fold(f64::INFINITY, f64::min);

    let t = if max > min && weight > 0.0 && (max.ln() - min.ln()).abs() > 1e-9 {
        ((weight.max(min).ln() - min.ln()) / (max.ln() - min.ln())).clamp(0.0, 1.0)
    } else {
        0.5
    };
    let t = t as f32;
    let shift = (index % 5) as i16 - 2;

    match theme {
        Theme::Dark => {
            let r = (40.0 + 46.0 * t) as i16 + shift;
            let g = (90.0 + 106.0 * t) as i16 + shift;
            let b = (140.0 + 94.0 * t) as i16 + shift;
            let fill = Color32::from_rgb(
                r.clamp(0, 255) as u8,
                g.clamp(0, 255) as u8,
                b.clamp(0, 255) as u8,
            );
            (fill, Color32::from_rgb(230, 232, 236))
        }
        Theme::Light => {
            let r = (170.0 + 40.0 * t) as i16 + shift;
            let g = (200.0 + 30.0 * t) as i16 + shift;
            let b = (235.0 + 15.0 * t) as i16 + shift;
            let fill = Color32::from_rgb(
                r.clamp(0, 255) as u8,
                g.clamp(0, 255) as u8,
                b.clamp(0, 255) as u8,
            );
            (fill, Color32::from_rgb(30, 32, 36))
        }
    }
}

fn parse_pid_from_label(label: &str) -> Option<u32> {
    let start = label.rfind('(')?;
    let end = label.rfind(')')?;
    label[start + 1..end].trim().parse().ok()
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{:.1} {}", value, UNITS[unit])
}