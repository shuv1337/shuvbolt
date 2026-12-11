//! The S2Code Dark palette, with OpenCode geometry and typography.

use std::sync::OnceLock;

use rune::{Color, Shadow, theme};
use rune_kit::{Elevation, KeybindMetrics, Kit, Palette, StateColors};

use crate::appearance::Theme;

pub fn kit(dark: bool, appearance: Theme) -> &'static Kit {
    if !dark || appearance == Theme::OpenCode {
        return rune_theme_opencode::kit(dark);
    }
    static KITS: [OnceLock<Kit>; 2] = [const { OnceLock::new() }; 2];
    let srgb = theme::blends_srgb();
    KITS[srgb as usize].get_or_init(|| theme::with_blend(srgb, build))
}

pub fn ceremony(dark: bool, appearance: Theme) -> (Color, Color) {
    if dark && appearance == Theme::S2Dark {
        (hex("#60a5fa"), hex("#dbeafe"))
    } else {
        (
            rune_theme_opencode::brand(dark),
            rune_theme_opencode::ember(dark, if dark { 12 } else { 7 }),
        )
    }
}

fn hex(value: &str) -> Color {
    rune::color::hex(value).unwrap_or_else(|| panic!("invalid S2Code Dark color: {value}"))
}

fn build() -> Kit {
    let mut k = rune_theme_opencode::kit(true).clone();
    let base = hex("#0c1119");
    let rail = hex("#121923");
    let raised = hex("#161d28");
    let neutral = hex("#1b232f");
    let lifted = hex("#1f2835");
    let rim = hex("#242f40");
    let rule = hex("#1a2230");
    let strong_rim = hex("#3b4b63");
    let accent = hex("#60a5fa");
    let link = hex("#93c5fd");
    let ink = hex("#e6ebf2");
    let muted = hex("#94a3b8");
    let faint = hex("#7c8aa0");
    let icon = hex("#cbd5e1");
    let white = hex("#ffffff");
    let black = hex("#000000");
    let tint = hex("#9ec2f8");
    let solve = |color: Color, alpha| theme::for_blend(color.alpha(alpha), base);
    let hover = solve(tint, 0.055);
    let state = |bg, fg, border, icon| StateColors {
        bg: hex(bg),
        fg: hex(fg),
        border: hex(border),
        icon: hex(icon),
    };
    k.c = Palette {
        page: base,
        bg_base: base,
        bg_deep: rail,
        layer_01: raised,
        layer_02: neutral,
        layer_03: lifted,
        layer_04: hex("#263142"),
        bg_inverse: ink,
        bg_contrast: ink,
        bg_button_neutral: neutral,
        bg_icon_button_contrast: ink,
        bg_accent: accent,
        submit_highlight: white.alpha(0.20),
        submit_hover: base.alpha(0.08),
        submit_fg: base,
        submit_icon: base,
        text_base: ink,
        text_muted: muted,
        text_faint: faint,
        text_inverse: base,
        text_contrast: base,
        text_accent: link,
        icon_base: icon,
        icon_muted: muted,
        icon_faint: faint,
        icon_inverse: base,
        icon_contrast: base,
        icon_accent: accent,
        border_muted: rule,
        border_base: rim,
        border_strong: strong_rim,
        border_focus: accent,
        hover,
        pressed: solve(tint, 0.085),
        contrast_hover: base.alpha(0.08),
        contrast_pressed: base.alpha(0.16),
        scrim: solve(hex("#04070c"), 0.58),
        depth_top: white.alpha(0.08),
        depth_bottom: black.alpha(0.08),
        white,
        black,
        knob: icon,
        knob_on: hex("#f8fafc"),
        success: state("#0f2922", "#34d399", "#1e4d3e", "#34d399"),
        warning: state("#2a1f0d", "#f59e0b", "#523b17", "#f59e0b"),
        danger: state("#2d1419", "#f87171", "#5c2630", "#f87171"),
        info: state("#12233b", "#93c5fd", "#1e3a5f", "#60a5fa"),
        surface_base: neutral,
        surface_weak: rail,
        surface_hover: hover,
        surface_raised: raised,
        surface_raised_base: neutral,
        surface_raised_hover: lifted,
        surface_float: raised,
        surface_disabled: raised,
        border_weak: rim,
        border_hover: strong_rim,
        border_active: hex("#475569"),
        border_disabled: rule,
        text_strong: ink,
        text_weak: muted,
        text_invert_strong: base,
        icon_weaker: faint,
        std_border: rim,
        std_icon: muted,
        std_icon_invert: base,
        std_icon_strong: icon,
        std_text: ink,
    };
    let ring = Shadow {
        spread: 0.5,
        color: rim,
        ..Shadow::default()
    };
    let inset = Shadow {
        color: solve(icon, 0.09),
        inset: true,
        ..ring
    };
    let drop = |y, blur, alpha| Shadow {
        y,
        blur,
        color: solve(black, alpha),
        ..Shadow::default()
    };
    let elevated = |y, blur, alpha| vec![ring, drop(y, blur, alpha)];
    let mut elevation = Elevation::default().with_input(vec![ring]);
    elevation.raised = elevated(1.0, 4.0, 0.24);
    elevation.floating = elevated(4.0, 12.0, 0.32);
    elevation.overlay = elevated(8.0, 24.0, 0.42);
    elevation.button_neutral = elevated(1.0, 2.0, 0.24);
    elevation.button_contrast = elevated(1.0, 3.0, 0.28);
    elevation.elements = elevated(1.0, 3.0, 0.22);
    elevation.switch_off = vec![inset];
    elevation.switch_on = vec![inset];
    elevation.md = elevated(4.0, 12.0, 0.32);
    elevation.knob = vec![inset, drop(1.0, 3.0, 0.28)];
    k.elevation = elevation;
    k.blend_over = Some(base);
    k.metrics.keybind = Some(KeybindMetrics {
        border_width: 0.5,
        border_color: rim,
        ..KeybindMetrics::kit(&k)
    });
    k
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dark_tokens_resolve_in_both_blend_modes_and_light_is_the_original_kit() {
        let srgb = theme::with_blend(true, || kit(true, Theme::S2Dark));
        let linear = theme::with_blend(false, || kit(true, Theme::S2Dark));
        assert!(!std::ptr::eq(srgb, linear));
        for mode in [true, false] {
            theme::with_blend(mode, || {
                for appearance in Theme::ALL {
                    assert!(std::ptr::eq(
                        kit(false, appearance),
                        rune_theme_opencode::kit(false)
                    ));
                }
                assert!(std::ptr::eq(
                    kit(true, Theme::OpenCode),
                    rune_theme_opencode::kit(true)
                ));
            });
        }
        for k in [srgb, linear] {
            let c = k.c;
            assert_eq!(k.blend_over, Some(hex("#0c1119")));
            assert_eq!(k.metrics.keybind.unwrap().border_width, 0.5);
            assert_eq!(k.metrics.keybind.unwrap().border_color, hex("#242f40"));
            for (color, value) in [
                (c.page, "#0c1119"),
                (c.bg_base, "#0c1119"),
                (c.bg_deep, "#121923"),
                (c.layer_01, "#161d28"),
                (c.layer_02, "#1b232f"),
                (c.layer_03, "#1f2835"),
                (c.layer_04, "#263142"),
                (c.text_base, "#e6ebf2"),
                (c.text_muted, "#94a3b8"),
                (c.text_faint, "#7c8aa0"),
                (c.bg_accent, "#60a5fa"),
                (c.text_accent, "#93c5fd"),
                (c.bg_contrast, "#e6ebf2"),
                (c.border_muted, "#1a2230"),
                (c.border_focus, "#60a5fa"),
                (c.border_weak, "#242f40"),
                (c.border_strong, "#3b4b63"),
                (c.border_active, "#475569"),
            ] {
                assert_eq!(color, hex(value), "{value}");
            }
            for background in [c.bg_base, c.bg_deep, c.surface_raised] {
                for (ink, minimum) in [
                    (c.text_base, 12.0),
                    (c.text_accent, 7.0),
                    (c.text_muted, 4.5),
                    (c.text_faint, 4.5),
                ] {
                    let ratio = (ink.luminance() + 0.05) / (background.luminance() + 0.05);
                    assert!(
                        ratio >= minimum,
                        "{ink:?} over {background:?}: {ratio:.2}:1"
                    );
                }
            }
            let cta = (c.bg_contrast.luminance() + 0.05) / (c.text_contrast.luminance() + 0.05);
            assert!(cta >= 12.0, "CTA contrast: {cta:.2}:1");
            for (name, state) in [
                ("success", c.success),
                ("warning", c.warning),
                ("danger", c.danger),
                ("info", c.info),
            ] {
                let ratio = (state.fg.luminance() + 0.05) / (state.bg.luminance() + 0.05);
                assert!(ratio >= 4.5, "{name} state contrast: {ratio:.2}:1");
            }
        }
        assert_eq!(
            ceremony(true, Theme::S2Dark),
            (hex("#60a5fa"), hex("#dbeafe"))
        );
        assert_eq!(
            ceremony(true, Theme::OpenCode),
            (
                rune_theme_opencode::brand(true),
                rune_theme_opencode::ember(true, 12)
            )
        );
        assert_eq!(
            ceremony(false, Theme::S2Dark),
            (
                rune_theme_opencode::brand(false),
                rune_theme_opencode::ember(false, 7)
            )
        );
        for (in_srgb, in_linear, alpha) in [
            (srgb.c.hover, linear.c.hover, 0.055),
            (srgb.c.pressed, linear.c.pressed, 0.085),
        ] {
            assert_eq!(in_srgb, hex("#9ec2f8").alpha(alpha));
            assert_eq!(in_linear, theme::srgb_equivalent(in_srgb, linear.c.bg_base));
        }
    }

    #[test]
    fn the_dark_palette_and_ceremony_have_no_purple_or_indigo() {
        for mode in [true, false] {
            let k = theme::with_blend(mode, || kit(true, Theme::S2Dark));
            let c = k.c;
            let (accent, flash) = ceremony(true, Theme::S2Dark);
            let colors = [
                c.page,
                c.bg_base,
                c.bg_deep,
                c.layer_01,
                c.layer_02,
                c.layer_03,
                c.layer_04,
                c.bg_inverse,
                c.bg_contrast,
                c.bg_button_neutral,
                c.bg_icon_button_contrast,
                c.bg_accent,
                c.submit_highlight,
                c.submit_hover,
                c.submit_fg,
                c.submit_icon,
                c.text_base,
                c.text_muted,
                c.text_faint,
                c.text_inverse,
                c.text_contrast,
                c.text_accent,
                c.icon_base,
                c.icon_muted,
                c.icon_faint,
                c.icon_inverse,
                c.icon_contrast,
                c.icon_accent,
                c.border_muted,
                c.border_base,
                c.border_strong,
                c.border_focus,
                c.hover,
                c.pressed,
                c.contrast_hover,
                c.contrast_pressed,
                c.scrim,
                c.depth_top,
                c.depth_bottom,
                c.white,
                c.black,
                c.knob,
                c.knob_on,
                c.surface_base,
                c.surface_weak,
                c.surface_hover,
                c.surface_raised,
                c.surface_raised_base,
                c.surface_raised_hover,
                c.surface_float,
                c.surface_disabled,
                c.border_weak,
                c.border_hover,
                c.border_active,
                c.border_disabled,
                c.text_strong,
                c.text_weak,
                c.text_invert_strong,
                c.icon_weaker,
                c.std_border,
                c.std_icon,
                c.std_icon_invert,
                c.std_icon_strong,
                c.std_text,
                accent,
                flash,
            ];
            let semantic = [c.success, c.info, c.warning, c.danger]
                .into_iter()
                .flat_map(|s| [s.bg, s.fg, s.border, s.icon]);
            let e = &k.elevation;
            let shadows = [
                &e.raised,
                &e.floating,
                &e.overlay,
                &e.button_neutral,
                &e.button_contrast,
                &e.elements,
                &e.switch_off,
                &e.switch_on,
                &e.md,
                &e.knob,
                e.input(),
            ]
            .into_iter()
            .flatten()
            .map(|s| s.color);
            for color in colors.into_iter().chain(semantic).chain(shadows) {
                let [r, g, b] = [color.r, color.g, color.b].map(rune::color::srgb_encode);
                let brightest = r.max(g).max(b);
                let darkest = r.min(g).min(b);
                let chroma = brightest - darkest;
                if chroma == 0.0 {
                    continue;
                }
                let saturation = chroma / (1.0 - (brightest + darkest - 1.0).abs());
                let sector = if brightest == r {
                    (g - b) / chroma
                } else if brightest == g {
                    (b - r) / chroma + 2.0
                } else {
                    (r - g) / chroma + 4.0
                };
                let hue = (sector * 60.0).rem_euclid(360.0);
                assert!(
                    saturation <= 0.25 || !(225.0..=300.0).contains(&hue),
                    "{color:?}, hue {hue:.1}"
                );
            }
        }
    }
}
