use egui::{FontData, FontDefinitions, FontFamily};
use std::path::PathBuf;
use std::sync::Arc;

/// Embedded SIL Open Font License Japanese fallback font (BIZ UDPGothic Regular, ~4.45 MB).
pub const FALLBACK_JP_FONT_BYTES: &[u8] =
    include_bytes!("../assets/fonts/BIZUDPGothic-Regular.ttf");

const WINDOWS_JP_FONT_CANDIDATES: &[&str] = &[
    "YuGothM.ttc",
    "YuGothR.ttc",
    "meiryo.ttc",
    "BIZ-UDGothicR.ttc",
    "NotoSansJP-VF.ttf",
    "msgothic.ttc",
];

fn load_windows_system_jp_font() -> Option<(&'static str, Vec<u8>)> {
    let windir = std::env::var_os("WINDIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let font_dir = windir.join("Fonts");
    for name in WINDOWS_JP_FONT_CANDIDATES {
        let p = font_dir.join(name);
        if let Ok(bytes) = std::fs::read(&p) {
            if !bytes.is_empty() {
                return Some((*name, bytes));
            }
        }
    }
    None
}

/// Configure `egui` fonts with Windows system Japanese fonts plus embedded OFL fallback.
pub fn install_japanese_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let mut jp_keys: Vec<String> = Vec::new();

    if let Some((sys_name, sys_bytes)) = load_windows_system_jp_font() {
        let key = format!("win_jp_{sys_name}");
        fonts
            .font_data
            .insert(key.clone(), Arc::new(FontData::from_owned(sys_bytes)));
        jp_keys.push(key);
    }

    fonts.font_data.insert(
        "jp_fallback".to_owned(),
        Arc::new(FontData::from_static(FALLBACK_JP_FONT_BYTES)),
    );
    jp_keys.push("jp_fallback".to_owned());

    for family in [FontFamily::Proportional, FontFamily::Monospace] {
        let entry = fonts.families.entry(family).or_default();
        for key in &jp_keys {
            entry.push(key.clone());
        }
    }

    ctx.set_fonts(fonts);
}

#[cfg(test)]
mod tests {
    use super::FALLBACK_JP_FONT_BYTES;

    #[test]
    fn embedded_jp_fallback_font_is_valid_ttf() {
        assert!(FALLBACK_JP_FONT_BYTES.len() > 1_000_000);
        assert!(FALLBACK_JP_FONT_BYTES.len() < 6 * 1024 * 1024);
        assert_eq!(&FALLBACK_JP_FONT_BYTES[..4], &[0x00, 0x01, 0x00, 0x00]);
    }
}
