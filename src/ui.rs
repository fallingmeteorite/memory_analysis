use eframe::egui;
use egui::{Color32, Pos2, Rect, Sense, Stroke, Vec2};

use crate::logic::{AppState, TreeNode, View};

const MAX_BLOCKS: usize = 50;

pub struct MemoryAnalyzerApp {
    state: AppState,
    hovered: Option<String>,
}

impl MemoryAnalyzerApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        setup_fonts(&cc.egui_ctx);
        Self { state: AppState::new(), hovered: None }
    }
}

impl eframe::App for MemoryAnalyzerApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // ───── 顶部工具栏 ─────
        egui::TopBottomPanel::top("toolbar").show(ctx, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if ui.button("🔄 刷新").clicked() {
                    self.state.refresh_processes();
                    self.hovered = None;
                }
                if self.state.view == View::Process {
                    if ui.button("⬅ 返回").clicked() {
                        self.state.back_to_system();
                        self.hovered = None;
                    }
                    ui.separator();
                    ui.label(format!("进程: {}", self.state.selected_process_name));
                } else {
                    ui.label(format!("共 {} 个进程", self.state.processes.len()));
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if let Some(err) = &self.state.last_error {
                        ui.colored_label(Color32::from_rgb(255, 120, 120), err);
                    } else {
                        ui.label("方块面积 ∝ 内存占用");
                    }
                });
            });
            ui.add_space(4.0);
        });

        // ───── 右侧进程详情面板（仅进程视图） ─────
        if self.state.view == View::Process {
            egui::SidePanel::right("process_detail")
                .resizable(true)
                .default_width(320.0)
                .min_width(240.0)
                .show(ctx, |ui| {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        ui.add_space(8.0);
                        ui.heading(&self.state.selected_process_name);
                        ui.separator();

                        if let Some(info) = &self.state.selected_process_info {
                            ui.label(format!("PID: {}", info.pid));
                            ui.add_space(2.0);
                            ui.label(format!("物理内存 (RSS): {}", format_bytes(info.rss)));
                            ui.label(format!("虚拟内存: {}", format_bytes(info.virtual_size)));

                            ui.add_space(6.0);
                            ui.label(egui::RichText::new("可执行文件路径:").strong());
                            if let Some(path) = &info.exe_path {
                                ui.label(egui::RichText::new(path).small().monospace());
                            } else {
                                ui.label(
                                    egui::RichText::new("(无法获取，可能为系统进程或无权限)")
                                        .italics()
                                        .color(Color32::GRAY),
                                );
                            }
                        } else {
                            ui.label("(进程信息不可用)");
                        }

                        ui.add_space(10.0);
                        ui.separator();
                        ui.label(egui::RichText::new("内存区域明细").strong());
                        ui.add_space(4.0);

                        let total: u64 =
                            self.state.memory_categories.iter().map(|c| c.size).sum();

                        if self.state.memory_categories.is_empty() {
                            ui.label(
                                egui::RichText::new("(无数据)").italics().color(Color32::GRAY),
                            );
                        } else {
                            for cat in &self.state.memory_categories {
                                let pct = if total > 0 {
                                    cat.size as f64 / total as f64 * 100.0
                                } else {
                                    0.0
                                };
                                ui.label(
                                    egui::RichText::new(format!(
                                        "{}:  {}  ({:.1}%)",
                                        cat.label,
                                        format_bytes(cat.size),
                                        pct
                                    ))
                                        .monospace(),
                                );
                            }
                        }

                        if let Some(err) = &self.state.last_error {
                            ui.add_space(10.0);
                            ui.separator();
                            ui.colored_label(Color32::from_rgb(255, 120, 120), err);
                        }

                        ui.add_space(8.0);
                    });
                });
        }

        // ───── 中央 Treemap ─────
        egui::CentralPanel::default().show(ctx, |ui| {
            let rect = ui.available_rect_before_wrap();
            if rect.width() < 20.0 || rect.height() < 20.0 {
                return;
            }

            let painter = ui.painter_at(rect);
            painter.rect_filled(rect, 0.0, Color32::from_rgb(18, 18, 22));

            let mut clicked: Option<(u32, String)> = None;
            let mut hovered_label: Option<String> = None;

            {
                let root = &self.state.tree_root;
                if root.children.is_empty() {
                    let msg = if self.state.last_error.is_some() {
                        "分析失败，请查看右侧错误信息"
                    } else {
                        "暂无数据"
                    };
                    painter.text(
                        rect.center(),
                        egui::Align2::CENTER_CENTER,
                        msg,
                        egui::FontId::proportional(16.0),
                        Color32::GRAY,
                    );
                    self.hovered = None;
                    return;
                }

                let display_children = prepare_display_children(&root.children);
                let weights: Vec<f64> =
                    display_children.iter().map(|c| c.weight.max(0.0)).collect();
                let total_weight: f64 = weights.iter().sum();
                let block_rects = squarify(&weights, rect.shrink(2.0));

                for (i, block_rect) in block_rects.iter().enumerate() {
                    if block_rect.width() < 2.0 || block_rect.height() < 2.0 {
                        continue;
                    }
                    let child = &display_children[i];
                    let color = block_color(i, child.weight, &display_children);

                    painter.rect_filled(*block_rect, 2.0, color);
                    painter.rect_stroke(
                        *block_rect,
                        2.0,
                        Stroke::new(1.0, Color32::from_rgb(10, 10, 15)),
                    );

                    let font_size = 13.0;
                    let padded = block_rect.shrink(4.0);
                    if padded.width() > 24.0 && padded.height() > 15.0 {
                        let text = shorten_label(&child.label, padded.width(), font_size);
                        painter.text(
                            padded.left_top(),
                            egui::Align2::LEFT_TOP,
                            text,
                            egui::FontId::proportional(font_size),
                            Color32::from_rgb(245, 245, 245),
                        );

                        // 第二行：大小
                        if padded.height() > 32.0 && padded.width() > 50.0 {
                            let size_text = format_bytes(child.weight as u64);
                            painter.text(
                                padded.left_top() + Vec2::new(0.0, font_size + 3.0),
                                egui::Align2::LEFT_TOP,
                                size_text,
                                egui::FontId::proportional(font_size - 2.0),
                                Color32::from_rgb(210, 210, 210),
                            );
                        }
                    }

                    let resp = ui.interact(
                        *block_rect,
                        egui::Id::new(("treemap_block", i)),
                        Sense::click(),
                    );

                    if resp.hovered() {
                        hovered_label = Some(child.label.clone());
                        painter.rect_stroke(
                            *block_rect,
                            2.0,
                            Stroke::new(2.5, Color32::WHITE),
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
                    resp.on_hover_ui(|ui| {
                        ui.label(egui::RichText::new(&child.label).strong().size(14.0));
                        ui.label(format!(
                            "{}  ({:.1}%)",
                            format_bytes(child.weight as u64),
                            pct
                        ));
                    });
                }
            }

            self.hovered = hovered_label;

            if let Some((pid, name)) = clicked {
                self.state.select_process(pid, &name);
            }
        });
    }
}

// ────────── 字体 ──────────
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
            fonts.font_data.insert(
                "chinese".to_owned(),
                egui::FontData::from_owned(bytes),
            );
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

    let mut style = (*ctx.style()).clone();
    style.text_styles = [
        (egui::TextStyle::Heading, egui::FontId::proportional(18.0)),
        (egui::TextStyle::Body, egui::FontId::proportional(14.0)),
        (egui::TextStyle::Monospace, egui::FontId::monospace(13.0)),
        (egui::TextStyle::Button, egui::FontId::proportional(14.0)),
        (egui::TextStyle::Small, egui::FontId::proportional(12.0)),
    ]
        .into();
    ctx.set_style(style);
}

// ────────── Top-N 聚合 ──────────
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

// ────────── squarify ──────────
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
    order.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    let scale = (rect.width() as f64) * (rect.height() as f64) / total;
    let areas: Vec<f64> = order.iter().map(|(_, w)| w * scale).collect();

    let mut remaining = rect;
    let mut idx = 0;

    while idx < order.len() && remaining.width() > 0.5 && remaining.height() > 0.5 {
        let short = remaining.width().min(remaining.height()) as f64;

        let mut row_end = idx + 1;
        let mut cur_worst = worst_ratio(&areas[idx..row_end], short);
        while row_end < order.len() {
            let cand_worst = worst_ratio(&areas[idx..=row_end], short);
            if cand_worst >= cur_worst {
                break;
            }
            cur_worst = cand_worst;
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
    let a = w * w * r_max / (s * s);
    let b = s * s / (w * w * r_min);
    a.max(b)
}

fn block_color(index: usize, weight: f64, siblings: &[TreeNode]) -> Color32 {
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

    let r = (30.0 + 50.0 * t) as u8;
    let g = (80.0 + 140.0 * t) as u8;
    let b = (130.0 + 110.0 * t) as u8;

    let shift = (index % 5) as i16 - 2;
    Color32::from_rgb(
        (r as i16 + shift).clamp(0, 255) as u8,
        (g as i16 + shift).clamp(0, 255) as u8,
        (b as i16 + shift).clamp(0, 255) as u8,
    )
}

fn shorten_label(label: &str, width: f32, font_size: f32) -> String {
    let char_width = font_size * 0.85;
    let max_chars = (width / char_width).max(1.0) as usize;
    let count = label.chars().count();
    if count <= max_chars {
        label.to_string()
    } else {
        let mut s: String = label.chars().take(max_chars.saturating_sub(1)).collect();
        s.push('…');
        s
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