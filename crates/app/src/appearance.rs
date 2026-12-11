//! The desktop's dark appearance preference, kept beside `app-shortcut`.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use crate::model::App;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Theme {
    #[default]
    S2Dark,
    OpenCode,
}

impl Theme {
    pub(crate) const ALL: [Self; 2] = [Self::S2Dark, Self::OpenCode];

    pub fn id(&self) -> &'static str {
        match self {
            Self::S2Dark => "s2-dark",
            Self::OpenCode => "opencode",
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::S2Dark => "S2Code Dark",
            Self::OpenCode => "OpenCode",
        }
    }

    pub fn parse(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|theme| theme.id() == id.trim())
    }
}

pub fn load(path: &Path) -> Theme {
    match fs::read_to_string(path) {
        Ok(value) => Theme::parse(&value).unwrap_or_else(|| {
            eprintln!("Ignoring the saved app theme: unrecognized theme");
            Theme::default()
        }),
        Err(e) => {
            if e.kind() != ErrorKind::NotFound {
                eprintln!("Couldn't read the saved app theme: {e}");
            }
            Theme::default()
        }
    }
}

pub fn save(path: &Path, theme: Theme) {
    let result = if theme == Theme::default() {
        match fs::remove_file(path) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            result => result,
        }
    } else {
        let temp = path.with_file_name(format!(".app-theme-{}", std::process::id()));
        path.parent()
            .map_or(Ok(()), fs::create_dir_all)
            .and_then(|()| fs::write(&temp, format!("{}\n", theme.id())))
            .and_then(|()| fs::rename(&temp, path))
            .inspect_err(|_| {
                fs::remove_file(&temp).ok();
            })
    };
    if let Err(e) = result {
        eprintln!("Couldn't save the app theme: {e}");
    }
}

impl App {
    pub fn set_theme(&mut self, next: Theme) {
        if self.theme == next {
            return;
        }
        self.theme = next;
        if let Some(path) = &self.theme_file {
            save(path, next);
        }
        if let Some(windows) = &self.windows {
            windows.set_theme(next);
        }
    }

    pub fn step_theme(&mut self, delta: i32) {
        let count = Theme::ALL.len() as i32;
        let at = i32::from(self.theme == Theme::OpenCode);
        self.set_theme(Theme::ALL[(at + delta.rem_euclid(count)).rem_euclid(count) as usize]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_preference_has_a_default_and_round_trips_without_leaving_temps() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app-theme");
        assert_eq!(load(&path), Theme::S2Dark);
        for (value, expected) in [
            ("garbage", Theme::S2Dark),
            ("", Theme::S2Dark),
            ("s2-dark", Theme::S2Dark),
            ("opencode\n", Theme::OpenCode),
        ] {
            fs::write(&path, value).unwrap();
            assert_eq!(load(&path), expected);
        }
        save(&path, Theme::OpenCode);
        assert_eq!(load(&path), Theme::OpenCode);
        save(&path, Theme::S2Dark);
        assert!(!path.exists());
        // A directory in the destination makes the rename fail.
        fs::create_dir(&path).unwrap();
        save(&path, Theme::OpenCode);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn theme_identities_and_app_stepping_persist_and_wrap() {
        assert_eq!(Theme::S2Dark.id(), "s2-dark");
        assert_eq!(Theme::S2Dark.name(), "S2Code Dark");
        assert_eq!(Theme::OpenCode.id(), "opencode");
        assert_eq!(Theme::OpenCode.name(), "OpenCode");
        assert_eq!(Theme::parse("  s2-dark \n"), Some(Theme::S2Dark));
        assert_eq!(Theme::parse("OPENCODE"), None);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app-theme");
        let (daemon, _, _) = crate::daemon::Daemon::scripted();
        let mut app = App::new(daemon);
        app.theme_file = Some(path.clone());
        assert_eq!(app.theme, Theme::S2Dark);

        app.step_theme(1);
        assert_eq!(app.theme, Theme::OpenCode);
        assert_eq!(load(&path), Theme::OpenCode);

        app.step_theme(1);
        assert_eq!(app.theme, Theme::S2Dark);
        assert!(!path.exists());

        app.step_theme(-1);
        assert_eq!(app.theme, Theme::OpenCode);
        assert_eq!(load(&path), Theme::OpenCode);
    }
}
