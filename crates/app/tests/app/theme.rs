//! Exercise the theme picker and shortcut reference in the headless vault.

use deadbolt_app::appearance::Theme;
use deadbolt_app::model::App;
use rune::{ElementInfo, Env, Key, Runtime};

fn scene(name: &'static str, size: (f32, f32), dark: bool) -> Runtime<App> {
    let spec = deadbolt_app::spec();
    let mut rt = rune::App::new(spec)
        .init(move || rune::tooling::initial_state(&deadbolt_app::spec(), Some(name)))
        .headless_runtime(size, Env::new(dark, 1.0));
    rt.frame(0.0);
    rt
}

fn element(rt: &Runtime<App>, key: &str) -> ElementInfo {
    rt.elements()
        .into_iter()
        .find(|el| !el.exiting && el.key.as_deref() == Some(key))
        .unwrap_or_else(|| panic!("missing element {key}"))
}

fn tap(rt: &mut Runtime<App>, key: Key) {
    rt.key(key.into());
    rt.frame(1.0 / 60.0);
}

#[test]
fn settings_changes_the_root_and_repaints_the_memoized_list() {
    let mut rt = scene("settings-appearance", (820.0, 540.0), true);
    let row_ink = |rt: &Runtime<App>| {
        rt.elements()
            .into_iter()
            .find(|el| el.text.as_deref() == Some("github.com"))
            .unwrap()
            .text_color
            .unwrap()
    };
    assert_eq!(element(&rt, "window").fill.hex(), "#121923ff");
    let initial_row = row_ink(&rt);
    assert_eq!(
        element(&rt, "segment0").label.as_deref(),
        Some("S2Code Dark")
    );
    assert_eq!(element(&rt, "segment1").label.as_deref(), Some("OpenCode"));

    tap(&mut rt, Key::Right);
    assert_eq!(rt.state.theme, Theme::OpenCode);
    assert_eq!(element(&rt, "window").fill.hex(), "#080808ff");
    assert_ne!(
        row_ink(&rt),
        initial_row,
        "sidebar rows repaint in the same frame"
    );
    tap(&mut rt, Key::Left);
    assert_eq!(rt.state.theme, Theme::S2Dark);
    assert_eq!(row_ink(&rt), initial_row);
    tap(&mut rt, Key::Text(" ".into()));
    assert_eq!(rt.state.theme, Theme::OpenCode);
    tap(&mut rt, Key::Enter);
    assert_eq!(rt.state.theme, Theme::S2Dark);

    // Upstream's Security rows push Appearance below an 820×540 fold.
    rt.update(|_, tx| tx.scroll_into_view("set-theme"));
    rt.frame(1.0 / 60.0);
    let (x, y) = rt.find("segment1").unwrap();
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.theme, Theme::OpenCode);

    rt.set_system_dark(false);
    rt.frame(1.0 / 60.0);
    let light_fill = element(&rt, "window").fill;
    let light_ink = row_ink(&rt);
    tap(&mut rt, Key::Left);
    assert_eq!(rt.state.theme, Theme::OpenCode, "first key shows the row");
    tap(&mut rt, Key::Left);
    assert_eq!(rt.state.theme, Theme::S2Dark);
    assert_eq!(element(&rt, "window").fill, light_fill);
    assert_eq!(row_ink(&rt), light_ink);
    assert!(
        rt.elements()
            .iter()
            .any(|e| e.text.as_deref() == Some("Light appearance follows your system"))
    );
}

#[test]
fn shortcut_cards_fit_at_the_minimum_window_size() {
    for (name, card) in [("actions", "actions"), ("sheet", "sheet")] {
        let mut rt = scene(name, (640.0, 420.0), true);
        rt.frame(1.0 / 60.0);
        let outer = rt
            .elements()
            .into_iter()
            .find(|el| el.key.as_deref() == Some(card) && matches!(el.role, "dialog" | "menu"))
            .unwrap();
        let [left, top, width, height] = outer.rect;
        assert!(
            left >= 24.0 && left + width <= 616.0 && top + height <= 420.0,
            "{name}: {:?}",
            outer.rect
        );
        let children = rt
            .elements()
            .into_iter()
            .filter(|el| {
                !el.exiting
                    && el
                        .path
                        .strip_prefix(&outer.path)
                        .is_some_and(|rest| rest.starts_with('/'))
            })
            .collect::<Vec<_>>();
        assert!(!children.is_empty());
        for child in &children {
            let [x, _, w, _] = child.rect;
            assert!(
                x >= left - 0.25 && x + w <= left + width + 0.25,
                "{} {:?}",
                child.path,
                child.rect
            );
        }
        let scroll = element(
            &rt,
            if card == "sheet" {
                "sheet-scroll"
            } else {
                "actions-scroll"
            },
        );
        assert!(
            scroll.rect[1] + scroll.rect[3] <= top + height,
            "{name}: scroll viewport leaves the card"
        );
        if cfg!(target_os = "linux") {
            let text = children
                .iter()
                .filter_map(|el| el.text.as_deref())
                .collect::<Vec<_>>();
            assert!(text.contains(&"Ctrl"), "{text:?}");
            assert!(!text.iter().any(|s| s.contains(['⌘', '⇧', '⌥', '⌃'])));
        }
    }
}

#[test]
fn the_sheet_reflects_the_configured_quick_panel_key() {
    let mut rt = scene("sheet", (820.0, 540.0), true);
    assert!(rt.find("shortcut-fallback").is_some());
    rt.update(|s, _| s.change_shortcut(None).unwrap());
    rt.frame(1.0 / 60.0);
    assert!(rt.find("shortcut-fallback").is_none());
    assert!(
        rt.elements()
            .iter()
            .any(|el| el.text.as_deref() == Some("Off"))
    );
}

#[test]
fn settings_updates_the_hidden_panel_before_the_fallback_opens_it() {
    use deadbolt_app::panel;
    use rune::WindowSpec;
    use serde_json::{Value, json};

    let dir = tempfile::tempdir().unwrap();
    let (background, script, tree) = (
        dir.path().join("background.gif"),
        dir.path().join("script.json"),
        dir.path().join("tree.json"),
    );
    // A single black pixel; the desktop runner scales it to the display.
    std::fs::write(
        &background,
        b"GIF89a\x01\0\x01\0\x80\0\0\0\0\0\xff\xff\xff,\0\0\0\0\x01\0\x01\0\0\x02\x02\x44\x01\0;",
    )
    .unwrap();
    std::fs::write(
        &script,
        json!([
            {"t": 0.1, "type": "key", "name": "Right"},
            {"t": 0.2, "type": "key", "name": " ", "cmd": true, "shift": true},
        ])
        .to_string(),
    )
    .unwrap();
    let args = [
        "--desktop",
        background.to_str().unwrap(),
        "--window",
        "panel",
        "--size",
        "960x720",
        "--scale",
        "1",
        "--theme",
        "dark",
        "--script",
        script.to_str().unwrap(),
        "--tree",
        tree.to_str().unwrap(),
        "--at",
        "0.3",
    ]
    .map(str::to_owned);

    let result = rune::try_run_windows_with_args(rune::RunOptions::default(), args, |_| {
        let main = rune::App::new(deadbolt_app::spec());
        let quick = rune::App::new(panel::spec()).windowless();
        let windows = panel::window::Windows::new(main.handle(), quick.handle());
        let main = main.init(move || {
            let mut s =
                rune::tooling::initial_state(&deadbolt_app::spec(), Some("settings-appearance"));
            s.windows = Some(windows);
            s
        });
        let quick = quick.init(|| {
            let mut s = rune::tooling::initial_state(&panel::spec(), Some("empty"));
            s.panel.as_mut().unwrap().phase = panel::Phase::Hidden;
            s
        });
        [
            WindowSpec::from_app("main", main),
            WindowSpec::from_app("panel", quick).configured_options(panel::window::options()),
        ]
    });
    if let Err(error) = result.as_ref()
        && error.contains("no GPU adapter")
    {
        eprintln!("skipped: headless runs need a GPU ({error})");
        return;
    }
    result.unwrap();
    let tree: Value = serde_json::from_slice(&std::fs::read(tree).unwrap()).unwrap();
    let panel = tree["windows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|window| window["key"] == "panel")
        .unwrap();
    assert_eq!(
        panel["visible"], true,
        "the main window's fallback opens the panel"
    );
    let card = tree["elements"]
        .as_array()
        .unwrap()
        .iter()
        .find(|el| el["key"] == "card")
        .unwrap();
    assert_eq!(card["fill"], rune_theme_opencode::kit(true).c.bg_base.hex());
}

#[test]
fn quick_panel_uses_selected_dark_theme_and_native_keycaps() {
    let spec = deadbolt_app::panel::spec();
    let mut rt = rune::App::new(spec)
        .init(move || rune::tooling::initial_state(&deadbolt_app::panel::spec(), Some("empty")))
        .headless_runtime(deadbolt_app::panel::SIZE, Env::new(true, 1.0));
    rt.frame(0.0);
    let s2_fill = element(&rt, "card").fill;
    assert_eq!(s2_fill.hex(), "#0c1119ff");
    if cfg!(target_os = "linux") {
        let elements = rt.elements();
        let texts: Vec<&str> = elements
            .iter()
            .filter_map(|el| el.text.as_deref())
            .collect();
        assert!(texts.contains(&"Ctrl"), "{texts:?}");
        assert!(!texts.iter().any(|s| s.contains(['⌘', '⇧', '⌥', '⌃'])));
    }
    rt.update(|s, tx| {
        tx.instant();
        s.set_theme(Theme::OpenCode);
    });
    rt.frame(1.0 / 60.0);
    assert_eq!(
        element(&rt, "card").fill,
        rune_theme_opencode::kit(true).c.bg_base
    );
}

#[test]
fn footers_and_sidebar_presence_fit_without_mid_keycap_clipping() {
    let mut rt = scene("vault", (820.0, 540.0), true);
    rt.frame(1.0 / 60.0);
    let hints = element(&rt, "hints").rect;
    let tools = element(&rt, "h-tools").rect;
    for key in ["h-copy", "h-user", "h-code"] {
        let r = element(&rt, key).rect;
        assert!(
            r[0] >= hints[0] && r[0] + r[2] <= tools[0] + 0.25,
            "{key} overlaps tools at 820x540: {r:?} vs tools {tools:?} in hints {hints:?}"
        );
    }
    assert!(tools[0] + tools[2] <= hints[0] + hints[2] + 0.25);

    let presence = element(&rt, "presence-label").rect;
    assert!(
        presence[2] >= 60.0,
        "sidebar presence label crushed: {presence:?}"
    );
    if !cfg!(target_os = "macos") {
        let panel = element(&rt, "h-panel");
        assert_eq!(panel.label.as_deref(), Some("Open quick panel"));
        assert!(
            panel.rect[2] <= 36.0,
            "compact icon trigger: {:?}",
            panel.rect
        );
        assert!(
            presence[0] + presence[2] <= panel.rect[0] + 0.25,
            "presence overlaps quick-panel trigger: {presence:?} vs {:?}",
            panel.rect
        );
    }

    // At minimum width, whole hints drop cleanly rather than clipping into tools.
    let mut narrow = scene("vault", (640.0, 420.0), true);
    narrow.frame(1.0 / 60.0);
    let narrow_tools = element(&narrow, "h-tools").rect;
    for key in ["h-copy", "h-user", "h-code"] {
        if let Some(el) = narrow
            .elements()
            .into_iter()
            .find(|e| !e.exiting && e.key.as_deref() == Some(key))
        {
            assert!(
                el.rect[0] + el.rect[2] <= narrow_tools[0] + 0.25,
                "{key} clips into tools at 640x420: {:?} vs {narrow_tools:?}",
                el.rect
            );
        }
    }

    // Quick panel footer fits all hints unclipped at its default size.
    let mut panel = rune::App::new(deadbolt_app::panel::spec())
        .init(|| rune::tooling::initial_state(&deadbolt_app::panel::spec(), Some("empty")))
        .headless_runtime(deadbolt_app::panel::SIZE, Env::new(true, 1.0));
    panel.frame(0.0);
    panel.frame(1.0 / 60.0);
    let foot = element(&panel, "footer").rect;
    let line = element(&panel, "footer-line").rect;
    let user = element(&panel, "h-user").rect;
    let code = element(&panel, "h-code").rect;
    let ptools = element(&panel, "h-tools").rect;
    assert!(
        line[0] + line[2] <= user[0] + 0.25,
        "line vs user: {line:?} / {user:?}"
    );
    assert!(
        user[0] + user[2] <= code[0] + 0.25,
        "user vs code: {user:?} / {code:?}"
    );
    assert!(
        code[0] + code[2] <= ptools[0] + 0.25,
        "code vs tools: {code:?} / {ptools:?}"
    );
    assert!(ptools[0] + ptools[2] <= foot[0] + foot[2] + 0.25);
}

#[test]
fn sheet_columns_fit_above_the_fold_at_default_window_size() {
    const WINDOW_H: f32 = 540.0;
    let mut rt = scene("sheet", (820.0, WINDOW_H), true);
    rt.frame(1.0 / 60.0);
    let sheet = element(&rt, "sheet").rect;
    let scroll = element(&rt, "sheet-scroll").rect;
    let grid = element(&rt, "shortcuts").rect;
    assert!(
        grid[3] <= scroll[3] + 0.5,
        "sheet overflows vertically at 820x540: content {} > viewport {}",
        grid[3],
        scroll[3]
    );
    // The card shrinks to its content, so measure spare room against its
    // height limit (24 pt inset on each side), not the current scroll height.
    let available = WINDOW_H - 48.0 - (sheet[3] - scroll[3]);
    assert!(
        available - grid[3] >= 20.0,
        "sheet content {} needs 20 pt of margin in the available {available} pt",
        grid[3]
    );
    assert!(
        rt.elements()
            .iter()
            .any(|el| el.text.as_deref() == Some("Copy secret field")),
        "Copy secret field sits under While editing"
    );
    assert!(
        !rt.elements()
            .iter()
            .any(|el| el.text.as_deref() == Some("Copy selected secret"))
    );
}

#[test]
fn a_pressed_theme_segment_leaves_the_keys_with_the_rows() {
    use deadbolt_app::settings::{Row, rows};
    let mut rt = scene("settings-appearance", (820.0, 540.0), true);
    rt.update(|_, tx| tx.scroll_into_view("set-theme"));
    rt.frame(1.0 / 60.0);
    let (x, y) = rt.find("segment1").unwrap();
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.theme, Theme::OpenCode);

    for _ in 0..20 {
        if rows(&rt.state).get(rt.state.nav.row) == Some(&Row::Clear) {
            break;
        }
        tap(&mut rt, Key::Up);
    }
    assert_eq!(rows(&rt.state).get(rt.state.nav.row), Some(&Row::Clear));
    let before = rt.state.clear_after;
    tap(&mut rt, Key::Right);
    assert_eq!(
        rt.state.theme,
        Theme::OpenCode,
        "← → follow the row, not the segment"
    );
    assert_ne!(rt.state.clear_after, before);
}
