mod analyzer;
mod logic;
mod ui;

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1280.0, 800.0])
            .with_title("Windows Memory Analyzer — WizTree 风格"),
        ..Default::default()
    };

    eframe::run_native(
        "mem_analyzer",
        options,
        Box::new(|cc| Ok(Box::new(ui::MemoryAnalyzerApp::new(cc)))),
    )
}