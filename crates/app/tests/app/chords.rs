//! Linux sends both the primary modifier alias and the physical Control bit.

use deadbolt_app::daemon::{Daemon, Job};
use deadbolt_app::model::App;
use deadbolt_app::{panel, spec};
use rune::{AppSpec, Env, Key, KeyEvent, Mods, Runtime};

const CTRL: Mods = Mods {
    cmd: true,
    ctrl: true,
    shift: false,
    alt: false,
    logo: false,
};
const CTRL_SHIFT: Mods = Mods {
    shift: true,
    ..CTRL
};

fn scene(spec: AppSpec<App>, name: &str) -> Runtime<App> {
    let state = rune::tooling::initial_state(&spec, Some(name));
    let mut rt = Runtime::new(state, spec.view, spec.size, Env::new(true, 1.0));
    rt.on_key = spec.on_key;
    rt.frame(0.0);
    rt
}

fn press(rt: &mut Runtime<App>, key: Key, mods: Mods) {
    rt.key(KeyEvent { key, mods });
    rt.frame(1.0 / 60.0);
}

fn ctrl(rt: &mut Runtime<App>, key: char) {
    press(rt, Key::Command(key), CTRL);
}

fn tap(rt: &mut Runtime<App>, key: Key) {
    press(rt, key, Mods::default());
}

fn click(rt: &mut Runtime<App>, key: &str) {
    let (x, y) = rt.find(key).unwrap_or_else(|| panic!("missing {key}"));
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    rt.frame(1.0 / 60.0);
}

fn assert_sheet_toggle(rt: &mut Runtime<App>) {
    ctrl(rt, '/');
    assert!(rt.find("sheet").is_some());
    ctrl(rt, '/');
    assert!(rt.find("sheet").is_none());
}

#[test]
fn actions_and_shortcut_sheet_work_in_the_main_window_only_as_applicable() {
    let mut rt = scene(spec(), "vault");
    ctrl(&mut rt, 'k');
    assert!(rt.find("actions").is_some());
    let actions = deadbolt_app::palette::actions(&rt.state);
    let settings = actions
        .iter()
        .position(|a| *a == deadbolt_app::palette::Action::Settings)
        .unwrap();
    assert_eq!(
        actions[settings + 1],
        deadbolt_app::palette::Action::Shortcuts
    );
    for _ in 0..=settings {
        tap(&mut rt, Key::Down);
    }
    tap(&mut rt, Key::Enter);
    assert!(rt.find("sheet").is_some());
    tap(&mut rt, Key::Escape);
    assert_sheet_toggle(&mut rt);
    click(&mut rt, "h-help");
    assert!(rt.find("sheet").is_some());
    tap(&mut rt, Key::Escape);
    click(&mut rt, "h-actions");
    assert!(rt.find("actions").is_some());
    tap(&mut rt, Key::Escape);

    ctrl(&mut rt, ',');
    assert!(rt.find("settings").is_some());
    assert_sheet_toggle(&mut rt);
    rt.update(|s, _| s.hotkey.recorder.begin());
    ctrl(&mut rt, '/');
    assert!(rt.find("sheet").is_none());

    for pane in ["trash", "security", "edit", "picker-open", "import"] {
        assert_sheet_toggle(&mut scene(spec(), pane));
    }

    let mut panel = scene(panel::spec(), "empty");
    let (daemon, jobs, _replies) = Daemon::scripted();
    panel.state.daemon = daemon;
    ctrl(&mut panel, 'k');
    assert!(panel.find("actions").is_some());
    assert!(panel.find("action-shortcuts").is_none());
    ctrl(&mut panel, '/');
    assert!(panel.find("sheet").is_none());
    tap(&mut panel, Key::Escape);
    ctrl(&mut panel, 'l');
    assert!(jobs.try_iter().any(|job| matches!(job, Job::Lock)));
    press(&mut panel, Key::Text(" ".into()), CTRL_SHIFT);
    assert!(matches!(
        panel.state.panel_phase(),
        Some(panel::Phase::Closing { .. })
    ));
}

#[test]
fn ctrl_routes_vault_actions_and_pane_changes() {
    let mut rt = scene(spec(), "vault-243");
    for n in 1..=9 {
        ctrl(&mut rt, char::from(b'0' + n));
        let id = &rt.state.visible()[usize::from(n - 1)].id;
        assert_eq!(rt.state.selected.as_deref(), Some(id.as_str()));
    }
    press(&mut rt, Key::Command('b'), CTRL_SHIFT);
    assert!(!rt.state.sidebar.is_open());
    ctrl(&mut rt, 'f');
    assert!(rt.state.sidebar.is_open() && rt.state.search.focused);

    let mut rt = scene(spec(), "vault");
    let (daemon, jobs, _replies) = Daemon::scripted();
    rt.state.daemon = daemon;
    ctrl(&mut rt, 'd');
    assert!(
        jobs.try_iter()
            .any(|job| matches!(job, Job::Favorite { .. }))
    );
    ctrl(&mut rt, 'o');
    assert_eq!(rt.take_url_requests(), ["https://github.com"]);
    press(&mut rt, Key::Backspace, CTRL);
    assert!(rt.state.edit.delete.is_some());
    tap(&mut rt, Key::Escape);
    press(&mut rt, Key::Backspace, CTRL_SHIFT);
    assert!(rt.state.trash_open());
    press(&mut rt, Key::Command('h'), CTRL_SHIFT);
    assert!(rt.state.security_open());
    press(&mut rt, Key::Command('i'), CTRL_SHIFT);
    assert!(rt.state.import_showing());
    ctrl(&mut rt, 'l');
    assert!(jobs.try_iter().any(|job| matches!(job, Job::Lock)));

    let mut rt = scene(spec(), "trash");
    let (daemon, jobs, _replies) = Daemon::scripted();
    rt.state.daemon = daemon;
    ctrl(&mut rt, 'r');
    assert!(jobs.try_iter().any(|job| matches!(
        job,
        Job::Trash {
            restore: Some(_),
            ..
        }
    )));
}

#[test]
fn ctrl_routes_form_chords_and_copies_only_the_selected_secret() {
    let mut rt = scene(spec(), "vault");
    ctrl(&mut rt, 'e');
    assert!(rt.state.editing());
    rt.update(|s, _| {
        let form = s.edit.form.as_mut().unwrap();
        form.name.focused = false;
        let field = form
            .fields
            .iter_mut()
            .find(|f| f.name == "password")
            .unwrap();
        field.edit.replace_text("synthetic password");
        field.edit.focused = true;
        field.edit.set_selection(0, field.edit.text.len());
    });
    rt.frame(1.0 / 60.0);
    ctrl(&mut rt, 'c');
    assert_eq!(
        rt.state.copy.as_ref().map(|copy| copy.field.as_str()),
        Some("password")
    );
    let (daemon, jobs, _replies) = Daemon::scripted();
    rt.state.daemon = daemon;
    ctrl(&mut rt, 's');
    assert!(jobs.try_iter().any(|job| matches!(job, Job::Save { .. })));

    let mut rt = scene(spec(), "vault");
    ctrl(&mut rt, 'n');
    assert!(rt.state.types_open());
    press(
        &mut rt,
        Key::Escape,
        Mods {
            shift: true,
            ..Mods::default()
        },
    );
    assert!(!rt.state.types_open(), "Shift+Esc closes the type picker");
    ctrl(&mut rt, 't');
    assert!(rt.state.types_open());
    tap(&mut rt, Key::Down);
    press(
        &mut rt,
        Key::Enter,
        Mods {
            shift: true,
            ..Mods::default()
        },
    );
    assert!(!rt.state.types_open(), "Shift+Enter picks the active type");
    assert_eq!(rt.state.edit.form.as_ref().unwrap().kind, "note");
    ctrl(&mut rt, 't');
    assert!(rt.state.types_open());
    ctrl(&mut rt, 't');
    assert!(!rt.state.types_open());
    press(&mut rt, Key::Tab, CTRL);
    assert_eq!(rt.state.edit.form.as_ref().unwrap().kind, "card");
    press(&mut rt, Key::Tab, CTRL_SHIFT);
    assert_eq!(rt.state.edit.form.as_ref().unwrap().kind, "note");
    press(&mut rt, Key::Tab, CTRL_SHIFT);
    assert_eq!(rt.state.edit.form.as_ref().unwrap().kind, "login");
    let (daemon, jobs, _replies) = Daemon::scripted();
    rt.state.daemon = daemon;
    rt.update(|s, _| {
        s.edit
            .form
            .as_mut()
            .unwrap()
            .name
            .replace_text("Linux fixture")
    });
    press(&mut rt, Key::Enter, CTRL);
    assert!(jobs.try_iter().any(|job| matches!(job, Job::Create { .. })));

    let mut rt = scene(spec(), "fix-password");
    press(&mut rt, Key::Command('c'), CTRL_SHIFT);
    assert_eq!(
        rt.state.copy.as_ref().map(|copy| copy.field.as_str()),
        Some("password")
    );
}

#[test]
fn the_search_keeps_normal_editing_chords() {
    let mut rt = scene(spec(), "vault");
    let clipboard = rune::clipboard::memory();
    rt.use_clipboard(&clipboard);
    ctrl(&mut rt, 'f');
    tap(&mut rt, Key::Text("git hub".into()));
    ctrl(&mut rt, 'a');
    assert_eq!(rt.state.search.selected(), "git hub");
    ctrl(&mut rt, 'c');
    assert_eq!(
        clipboard
            .text()
            .map(|text| text.as_str().to_owned())
            .as_deref(),
        Some("git hub")
    );
    assert!(
        rt.state.copy.is_none(),
        "plain copy does not enter the secret clipboard"
    );
    ctrl(&mut rt, 'x');
    assert!(rt.state.search.text.is_empty());
    ctrl(&mut rt, 'v');
    rt.frame(1.0 / 60.0);
    assert_eq!(rt.state.search.text, "git hub");
    ctrl(&mut rt, 'z');
    assert!(rt.state.search.text.is_empty());
    ctrl(&mut rt, 'y');
    assert_eq!(rt.state.search.text, "git hub");
    press(&mut rt, Key::Backspace, CTRL);
    assert_eq!(rt.state.search.text, "git ");
    assert!(rt.state.edit.delete.is_none());
}

/// The Ask card: Ctrl+Enter allows 15m, plain Enter once, and Enter with any
/// other modifier does nothing.
#[test]
fn ask_card_keys_follow_the_primary_chord() {
    use deadbolt_proto::daemon::AskDecision;
    let decide = |key: Key, mods: Mods| {
        let mut panel = scene(panel::spec(), "ask-broker");
        let (daemon, jobs, _replies) = Daemon::scripted();
        panel.state.daemon = daemon;
        panel.update(|s, _| s.ask.as_mut().unwrap().id = Some("ask".into()));
        panel.frame(1.0 / 60.0);
        press(&mut panel, key, mods);
        jobs.try_iter()
            .filter_map(|job| match job {
                Job::AskDecide { decision, .. } => Some(decision),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(decide(Key::Enter, CTRL), vec![AskDecision::AllowSession]);
    assert_eq!(
        decide(Key::Enter, Mods::default()),
        vec![AskDecision::AllowOnce]
    );
    assert_eq!(
        decide(Key::Escape, Mods::default()),
        vec![AskDecision::Deny]
    );
    let shift = Mods {
        shift: true,
        ..Mods::default()
    };
    assert_eq!(decide(Key::Enter, shift), vec![]);
}
