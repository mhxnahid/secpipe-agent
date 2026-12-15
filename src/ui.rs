//! `secpipe ui`: browse `secpipe scan` results in the terminal.
//!
//! Shows the saved `last-scan.json` (or scans first when there is none / paths were given).
//! A rescan runs this binary as `secpipe scan --json` in the background, so the scan itself
//! (server upload, Trivy fallback, ignore rules) behaves exactly as on the command line.
//! The only file it writes is `conf.d/90-ui-ignores.toml` next to the config in use.
use crate::config::{self, Config};
use crate::model::Severity;
use crate::{scan, util};
use anyhow::{Context, Result, bail};
use ratatui::Frame;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, List, ListItem, ListState, Paragraph, Wrap};
use serde::Deserialize;
use std::collections::HashMap;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Ignore entries added here land in this file (in the `conf.d` of the config in use).
const IGNORE_FILE: &str = "90-ui-ignores.toml";

pub struct Opts {
    /// `-c` as given: the rescan child gets the same one.
    pub config: PathBuf,
    pub paths: Vec<PathBuf>,
    pub local: bool,
    pub no_vulns: bool,
}

// ---------------------------------------------------------------- scan result (lenient view)

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct View {
    host: String,
    started_at: String,
    duration_ms: u64,
    roots: Vec<String>,
    vulns_source: String,
    vulns_note: Option<String>,
    projects: Vec<Proj>,
    errors: Vec<String>,
    truncated: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Proj {
    path: String,
    repo: Option<String>,
    subdir: Option<String>,
    kinds: Vec<String>,
    findings: Vec<Item>,
    packages: Vec<serde::de::IgnoredAny>,
}

#[derive(Debug, Clone, Deserialize)]
struct Item {
    #[serde(default)]
    check: String,
    key: String,
    severity: Severity,
    #[serde(default)]
    title: String,
    #[serde(default)]
    details: String,
}

impl Item {
    /// The text after `Fix:` in the details (a command for vulnerable packages).
    fn fix(&self) -> Option<&str> {
        self.details.lines().find_map(|l| l.trim().strip_prefix("Fix:")).map(str::trim).filter(|s| !s.is_empty())
    }

    /// `<type>/<name>` of a vulnerable package: ignores it in every project.
    fn package(&self) -> Option<&str> {
        (self.check == "vulns").then(|| self.key.rsplit_once(':').map(|(_, p)| p)).flatten()
    }
}

// ---------------------------------------------------------------- state

#[derive(Debug, Clone, Copy, PartialEq)]
enum Focus {
    Projects,
    Findings,
    Details,
}

#[derive(Debug, PartialEq)]
enum Input {
    None,
    Filter,
    Ignore { entry: String, reason: String },
}

struct Scan {
    rx: mpsc::Receiver<Result<(View, String), String>>,
    since: Instant,
}

struct App {
    view: Option<View>,
    focus: Focus,
    /// 0 = all projects, n = project n-1.
    proj: ListState,
    find: ListState,
    scroll: u16,
    filter: String,
    min_sev: Severity,
    input: Input,
    status: String,
    scan: Option<Scan>,
    /// `[scan] ignore` in effect, plus entries added in this session.
    ignore: Vec<String>,
    ignore_file: PathBuf,
    home: String,
    quit: bool,
}

pub fn run(cfg: &Config, opts: Opts) -> Result<()> {
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        bail!("`secpipe ui` needs a terminal; use `secpipe scan` (or `secpipe scan --json`) instead");
    }
    let mut app = App::new(cfg.scan.ignore.clone(), ignore_file(&opts.config));
    let saved = scan::state_dir(cfg).join("last-scan.json");
    match std::fs::read(&saved).ok().map(|b| serde_json::from_slice::<View>(&b)) {
        Some(Ok(v)) if opts.paths.is_empty() => app.load(v),
        Some(Err(e)) if opts.paths.is_empty() => app.status = format!("{} unreadable ({e}): scanning", saved.display()),
        _ => {}
    }
    if app.view.is_none() {
        app.start_scan(cfg, &opts);
    }

    let mut term = ratatui::try_init().context("starting the terminal UI")?;
    let res = (|| -> Result<()> {
        while !app.quit {
            term.draw(|f| app.draw(f))?;
            app.poll_scan();
            if event::poll(Duration::from_millis(200))?
                && let Event::Key(k) = event::read()?
                && k.kind == KeyEventKind::Press
                && let Some(Action::Rescan) = app.key(k)
            {
                app.start_scan(cfg, &opts);
            }
        }
        Ok(())
    })();
    ratatui::restore();
    res
}

/// Where `i`/`I` write: `conf.d/` of the file `secpipe scan` reads (the per-user config
/// when not root and `-c` is the default).
fn ignore_file(config_path: &Path) -> PathBuf {
    let base = if config_path != Path::new(config::DEFAULT_CONFIG) || util::is_root() {
        config_path.to_path_buf()
    } else {
        config::user_config().unwrap_or_else(|| config_path.to_path_buf())
    };
    config::conf_dir(&base).join(IGNORE_FILE)
}

enum Action {
    Rescan,
}

impl App {
    fn new(ignore: Vec<String>, ignore_file: PathBuf) -> Self {
        let mut proj = ListState::default();
        proj.select(Some(0));
        App {
            view: None,
            focus: Focus::Findings,
            proj,
            find: ListState::default(),
            scroll: 0,
            filter: String::new(),
            min_sev: Severity::Info,
            input: Input::None,
            status: String::new(),
            scan: None,
            ignore,
            ignore_file,
            home: std::env::var("HOME").unwrap_or_default(),
            quit: false,
        }
    }

    fn load(&mut self, v: View) {
        let n = v.projects.len();
        self.view = Some(v);
        if self.proj.selected().is_none_or(|s| s > n) {
            self.proj.select(Some(0));
        }
        self.clamp();
    }

    fn start_scan(&mut self, cfg: &Config, opts: &Opts) {
        if self.scan.is_some() {
            return;
        }
        let Ok(exe) = std::env::current_exe() else {
            self.status = "cannot find the secpipe binary to rescan".into();
            return;
        };
        let mut args: Vec<String> = vec!["-c".into(), opts.config.display().to_string(), "scan".into(), "--json".into()];
        if opts.local {
            args.push("--local".into());
        }
        if opts.no_vulns {
            args.push("--no-vulns".into());
        }
        args.extend(opts.paths.iter().map(|p| p.display().to_string()));
        // the child's own limits (Trivy, server) apply first; this is the backstop
        let timeout = Duration::from_secs(cfg.scan.trivy_timeout_secs.max(30) + 600);
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let argv: Vec<&str> = args.iter().map(String::as_str).collect();
            let out = util::run(&exe.to_string_lossy(), &argv, timeout);
            let res = match out {
                None => Err("could not start the scan".to_string()),
                Some(o) if o.ok() => serde_json::from_str::<View>(&o.stdout)
                    .map(|v| (v, last_line(&o.stderr)))
                    .map_err(|e| format!("unreadable scan output: {e}")),
                Some(o) if o.code.is_none() => Err(format!("scan timed out after {}s", timeout.as_secs())),
                Some(o) => Err(last_line(&o.stderr)),
            };
            let _ = tx.send(res);
        });
        self.scan = Some(Scan { rx, since: Instant::now() });
    }

    fn poll_scan(&mut self) {
        let Some(s) = &self.scan else { return };
        let res = match s.rx.try_recv() {
            Ok(r) => r,
            Err(mpsc::TryRecvError::Empty) => return,
            Err(mpsc::TryRecvError::Disconnected) => Err("scan aborted".into()),
        };
        self.scan = None;
        match res {
            Ok((v, note)) => {
                self.status = if note.is_empty() { "scan finished".into() } else { note };
                self.load(v);
            }
            Err(e) => self.status = format!("scan failed: {e}"),
        }
    }

    // ------------------------------------------------------------ selection

    fn visible(&self, p: &Proj, f: &Item) -> bool {
        if f.severity < self.min_sev || scan::ignored(&self.ignore, &f.key) {
            return false;
        }
        let q = self.filter.to_lowercase();
        q.is_empty() || [&f.title, &f.key, &f.check, &p.path].iter().any(|s| s.to_lowercase().contains(&q))
    }

    /// (project, finding) indexes shown in the findings list.
    fn rows(&self) -> Vec<(usize, usize)> {
        let Some(v) = &self.view else { return vec![] };
        let sel = self.proj.selected().unwrap_or(0);
        let mut out = vec![];
        for (pi, p) in v.projects.iter().enumerate() {
            if sel != 0 && sel - 1 != pi {
                continue;
            }
            out.extend(p.findings.iter().enumerate().filter(|(_, f)| self.visible(p, f)).map(|(fi, _)| (pi, fi)));
        }
        if sel == 0 {
            out.sort_by_key(|&(pi, fi)| std::cmp::Reverse(v.projects[pi].findings[fi].severity));
        }
        out
    }

    fn selected(&self) -> Option<(&Proj, &Item)> {
        let v = self.view.as_ref()?;
        let (pi, fi) = *self.rows().get(self.find.selected()?)?;
        Some((&v.projects[pi], &v.projects[pi].findings[fi]))
    }

    fn clamp(&mut self) {
        let n = self.rows().len();
        match self.find.selected() {
            _ if n == 0 => self.find.select(None),
            None => self.find.select(Some(0)),
            Some(i) if i >= n => self.find.select(Some(n - 1)),
            _ => {}
        }
    }

    fn move_by(&mut self, d: isize) {
        match self.focus {
            Focus::Projects => {
                let n = self.view.as_ref().map_or(0, |v| v.projects.len()) + 1;
                let i = self.proj.selected().unwrap_or(0).saturating_add_signed(d).min(n - 1);
                self.proj.select(Some(i));
                self.find.select(Some(0));
                self.scroll = 0;
                self.clamp();
            }
            Focus::Findings => {
                let n = self.rows().len();
                if n > 0 {
                    self.find.select(Some(self.find.selected().unwrap_or(0).saturating_add_signed(d).min(n - 1)));
                }
                self.scroll = 0;
            }
            Focus::Details => self.scroll = self.scroll.saturating_add_signed(d as i16),
        }
    }

    // ------------------------------------------------------------ keys

    fn key(&mut self, k: KeyEvent) -> Option<Action> {
        if k.modifiers.contains(KeyModifiers::CONTROL) && k.code == KeyCode::Char('c') {
            self.quit = true;
            return None;
        }
        match std::mem::replace(&mut self.input, Input::None) {
            Input::Filter => {
                match k.code {
                    KeyCode::Enter => {}
                    KeyCode::Esc => self.filter.clear(),
                    KeyCode::Backspace => {
                        self.filter.pop();
                        self.input = Input::Filter;
                    }
                    KeyCode::Char(c) => {
                        self.filter.push(c);
                        self.input = Input::Filter;
                    }
                    _ => self.input = Input::Filter,
                }
                self.find.select(Some(0));
                self.clamp();
                return None;
            }
            Input::Ignore { entry, mut reason } => {
                match k.code {
                    KeyCode::Enter => self.add_ignore(&entry, reason.trim()),
                    KeyCode::Esc => self.status = "not ignored".into(),
                    KeyCode::Backspace => {
                        reason.pop();
                        self.input = Input::Ignore { entry, reason };
                    }
                    KeyCode::Char(c) => {
                        reason.push(c);
                        self.input = Input::Ignore { entry, reason };
                    }
                    _ => self.input = Input::Ignore { entry, reason },
                }
                return None;
            }
            Input::None => {}
        }
        match k.code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Esc if !self.filter.is_empty() => {
                self.filter.clear();
                self.clamp();
            }
            KeyCode::Esc => self.quit = true,
            KeyCode::Tab => self.focus = match self.focus { Focus::Projects => Focus::Findings, Focus::Findings => Focus::Details, Focus::Details => Focus::Projects },
            KeyCode::BackTab => self.focus = match self.focus { Focus::Projects => Focus::Details, Focus::Findings => Focus::Projects, Focus::Details => Focus::Findings },
            KeyCode::Left | KeyCode::Char('h') => self.focus = if self.focus == Focus::Details { Focus::Findings } else { Focus::Projects },
            KeyCode::Right | KeyCode::Char('l') | KeyCode::Enter => self.focus = if self.focus == Focus::Projects { Focus::Findings } else { Focus::Details },
            KeyCode::Down | KeyCode::Char('j') => self.move_by(1),
            KeyCode::Up | KeyCode::Char('k') => self.move_by(-1),
            KeyCode::Home | KeyCode::Char('g') => self.move_by(-10_000),
            KeyCode::End | KeyCode::Char('G') => self.move_by(10_000),
            KeyCode::PageDown | KeyCode::Char(' ') => self.scroll = self.scroll.saturating_add(10),
            KeyCode::PageUp => self.scroll = self.scroll.saturating_sub(10),
            KeyCode::Char('/') => self.input = Input::Filter,
            KeyCode::Char('s') => {
                self.min_sev = match self.min_sev { Severity::Info => Severity::Warning, Severity::Warning => Severity::Error, _ => Severity::Info };
                self.clamp();
            }
            KeyCode::Char('r') => return Some(Action::Rescan),
            KeyCode::Char('y') => {
                self.status = match self.selected().map(|(_, f)| f.fix().map(str::to_string)) {
                    None => "no finding selected".into(),
                    Some(None) => "this finding has no fix line".into(),
                    Some(Some(fix)) => format!("{}: {fix}", copy(&fix)),
                }
            }
            KeyCode::Char('i') => match self.selected() {
                Some((_, f)) => self.input = Input::Ignore { entry: f.key.clone(), reason: String::new() },
                None => self.status = "no finding selected".into(),
            },
            KeyCode::Char('I') => match self.selected().map(|(_, f)| f.package()) {
                Some(Some(pkg)) => self.input = Input::Ignore { entry: pkg.to_string(), reason: String::new() },
                Some(None) => self.status = "I ignores a vulnerable package in every project; use i for this finding".into(),
                None => self.status = "no finding selected".into(),
            },
            _ => {}
        }
        None
    }

    fn add_ignore(&mut self, entry: &str, reason: &str) {
        let today = util::now_rfc3339().get(..10).unwrap_or_default().to_string();
        let note = if reason.is_empty() { format!("added {today}") } else { format!("{reason} ({today})") };
        let mut list = self.ignore.clone();
        if !list.iter().any(|e| e == entry) {
            list.push(entry.to_string());
        }
        match write_ignores(&self.ignore_file, &list, entry, &note) {
            Ok(()) => {
                self.ignore = list;
                self.status = format!("ignored {entry} (in {})", self.ignore_file.display());
                self.clamp();
            }
            Err(e) => self.status = format!("could not save: {e:#}"),
        }
    }

    // ------------------------------------------------------------ drawing

    fn draw(&mut self, f: &mut Frame) {
        let [head, main, details, foot] =
            Layout::vertical([Constraint::Length(2), Constraint::Percentage(45), Constraint::Min(5), Constraint::Length(1)]).areas(f.area());
        let [projects, findings] = Layout::horizontal([Constraint::Percentage(35), Constraint::Min(20)]).areas(main);
        f.render_widget(Paragraph::new(self.header()), head);
        self.draw_projects(f, projects);
        self.draw_findings(f, findings);
        self.draw_details(f, details);
        f.render_widget(Paragraph::new(self.footer()), foot);
    }

    fn block(&self, title: String, focus: Focus) -> Block<'static> {
        let style = if self.focus == focus { Style::new().fg(Color::Cyan) } else { Style::new().fg(Color::DarkGray) };
        Block::bordered().title(title).border_style(style)
    }

    fn header(&self) -> Text<'static> {
        let Some(v) = &self.view else {
            return Text::from(vec![Line::from(Span::styled("secpipe ui", Style::new().bold())), Line::from("no scan result yet")]);
        };
        let all: Vec<&Item> = v.projects.iter().flat_map(|p| p.findings.iter().filter(|f| self.visible(p, f))).collect();
        let count = |s: &[Severity]| all.iter().filter(|f| s.contains(&f.severity)).count();
        let mut l1 = vec![
            Span::styled("secpipe ui", Style::new().bold()),
            Span::raw(format!("  {}  ·  scanned {}  ·  {} project(s)  ·  ", v.host, age(&v.started_at), v.projects.len())),
            Span::styled(format!("{} error", count(&[Severity::Error, Severity::Fatal])), sev_style(Severity::Error)),
            Span::raw("  "),
            Span::styled(format!("{} warning", count(&[Severity::Warning])), sev_style(Severity::Warning)),
            Span::raw("  "),
            Span::styled(format!("{} info", count(&[Severity::Info])), sev_style(Severity::Info)),
        ];
        if self.min_sev > Severity::Info {
            l1.push(Span::raw(format!("  (showing {}+)", self.min_sev.as_str())));
        }
        let vulns = match (v.vulns_source.as_str(), &v.vulns_note) {
            ("none", Some(n)) => Span::styled(format!("vulnerabilities not checked: {n}"), Style::new().fg(Color::Yellow)),
            (src, Some(n)) => Span::styled(format!("vulnerabilities: {src} ({n})"), Style::new().fg(Color::Yellow)),
            (src, None) => Span::styled(format!("vulnerabilities: {src}"), Style::new().fg(Color::DarkGray)),
        };
        let mut l2 = vec![vulns];
        if !v.errors.is_empty() || v.truncated {
            l2.push(Span::styled(
                format!("  ·  {} unreadable file(s){}", v.errors.len(), if v.truncated { ", search truncated" } else { "" }),
                Style::new().fg(Color::Yellow),
            ));
        }
        Text::from(vec![Line::from(l1), Line::from(l2)])
    }

    fn draw_projects(&mut self, f: &mut Frame, area: Rect) {
        let mut items = vec![];
        if let Some(v) = &self.view {
            let total: usize = v.projects.iter().map(|p| p.findings.iter().filter(|x| self.visible(p, x)).count()).sum();
            items.push(ListItem::new(Line::from(vec![Span::raw("  "), Span::styled(format!("All projects  {total}"), Style::new().bold())])));
            for p in &v.projects {
                let shown: Vec<&Item> = p.findings.iter().filter(|x| self.visible(p, x)).collect();
                let worst = shown.iter().map(|x| x.severity).max();
                let mark = match worst {
                    Some(s) => Span::styled(format!("{} ", sev_letter(s)), sev_style(s)),
                    None => Span::styled("✓ ", Style::new().fg(Color::Green)),
                };
                items.push(ListItem::new(Line::from(vec![
                    mark,
                    Span::raw(self.tilde(&p.path)),
                    Span::styled(format!("  {}", p.kinds.join(",")), Style::new().fg(Color::DarkGray)),
                    Span::raw(if shown.is_empty() { String::new() } else { format!("  {}", shown.len()) }),
                ])));
            }
        }
        let list = List::new(items).block(self.block(" Projects ".into(), Focus::Projects)).highlight_style(Style::new().add_modifier(Modifier::REVERSED));
        f.render_stateful_widget(list, area, &mut self.proj);
    }

    fn draw_findings(&mut self, f: &mut Frame, area: Rect) {
        let rows = self.rows();
        let all = self.proj.selected().unwrap_or(0) == 0;
        let items: Vec<ListItem> = match &self.view {
            Some(v) => rows
                .iter()
                .map(|&(pi, fi)| {
                    let x = &v.projects[pi].findings[fi];
                    let mut spans = vec![Span::styled(format!("{:<8}", x.severity.as_str()), sev_style(x.severity))];
                    if all {
                        spans.push(Span::styled(format!("{}  ", short_path(&v.projects[pi].path)), Style::new().fg(Color::DarkGray)));
                    }
                    spans.push(Span::raw(x.title.clone()));
                    ListItem::new(Line::from(spans))
                })
                .collect(),
            None => vec![],
        };
        let mut title = format!(" Findings ({}) ", rows.len());
        if !self.filter.is_empty() {
            title = format!(" Findings ({}) · filter: {} ", rows.len(), self.filter);
        }
        let list = List::new(items).block(self.block(title, Focus::Findings)).highlight_style(Style::new().add_modifier(Modifier::REVERSED));
        f.render_stateful_widget(list, area, &mut self.find);
    }

    fn draw_details(&mut self, f: &mut Frame, area: Rect) {
        let text = match self.selected() {
            Some((p, x)) => {
                let mut lines = vec![
                    Line::from(Span::styled(x.title.clone(), sev_style(x.severity).add_modifier(Modifier::BOLD))),
                    Line::from(Span::styled(format!("{} · {} · {}", x.severity.as_str(), x.check, x.key), Style::new().fg(Color::DarkGray))),
                ];
                let mut where_ = self.tilde(&p.path);
                if let Some(r) = &p.repo {
                    where_.push_str(&format!("  ({r}{})", p.subdir.as_deref().filter(|s| !s.is_empty()).map(|s| format!(" [{s}]")).unwrap_or_default()));
                }
                lines.push(Line::from(Span::styled(where_, Style::new().fg(Color::DarkGray))));
                lines.push(Line::raw(""));
                for l in x.details.lines() {
                    let style = if l.starts_with("Fix:") { Style::new().fg(Color::Green) } else { Style::new() };
                    lines.push(Line::from(Span::styled(l.to_string(), style)));
                }
                Text::from(lines)
            }
            None => self.summary(),
        };
        let max = (text.lines.len() as u16).saturating_sub(1);
        self.scroll = self.scroll.min(max);
        let p = Paragraph::new(text).wrap(Wrap { trim: false }).scroll((self.scroll, 0)).block(self.block(" Details ".into(), Focus::Details));
        f.render_widget(p, area);
    }

    /// Details pane without a selected finding.
    fn summary(&self) -> Text<'static> {
        let Some(v) = &self.view else {
            return Text::from(if self.scan.is_some() { "Scanning…" } else { "No scan result. Press r to scan." });
        };
        let mut lines = vec![];
        let sel = self.proj.selected().unwrap_or(0);
        if sel > 0 {
            let p = &v.projects[sel - 1];
            lines.push(Line::from(Span::styled(self.tilde(&p.path), Style::new().bold())));
            if let Some(r) = &p.repo {
                lines.push(Line::raw(format!("repository: {r}{}", p.subdir.as_deref().filter(|s| !s.is_empty()).map(|s| format!(" [{s}]")).unwrap_or_default())));
            }
            lines.push(Line::raw(format!("{} · {} package(s)", p.kinds.join(", "), p.packages.len())));
            lines.push(Line::raw(""));
            lines.push(Line::raw(if p.findings.is_empty() { "No findings." } else { "No findings match the filter." }));
        } else {
            let packages: usize = v.projects.iter().map(|p| p.packages.len()).sum();
            lines.push(Line::raw(format!("Searched {}", v.roots.iter().map(|r| self.tilde(r)).collect::<Vec<_>>().join(", "))));
            lines.push(Line::raw(format!(
                "{} project(s), {packages} package(s), {:.1}s, at {}",
                v.projects.len(),
                v.duration_ms as f64 / 1000.0,
                v.started_at
            )));
            if v.projects.is_empty() {
                lines.push(Line::raw("No projects found. Pass directories: secpipe ui ~/projects"));
            }
        }
        if !self.ignore.is_empty() {
            lines.push(Line::raw(""));
            lines.push(Line::raw(format!("{} ignore entr{} in effect ([scan] ignore).", self.ignore.len(), if self.ignore.len() == 1 { "y" } else { "ies" })));
        }
        if !v.errors.is_empty() {
            lines.push(Line::raw(""));
            lines.push(Line::from(Span::styled("Unreadable:", Style::new().fg(Color::Yellow))));
            lines.extend(v.errors.iter().map(|e| Line::raw(format!("  {e}"))));
        }
        if v.truncated {
            lines.push(Line::raw("Stopped after 20,000 directories: narrow the paths or set [scan] skip_paths."));
        }
        Text::from(lines)
    }

    fn footer(&self) -> Line<'static> {
        let key = |k: &str| Span::styled(k.to_string(), Style::new().fg(Color::Cyan).bold());
        match &self.input {
            Input::Filter => Line::from(vec![key("filter: "), Span::raw(format!("{}▏", self.filter)), Span::styled("   Enter keep · Esc clear", Style::new().fg(Color::DarkGray))]),
            Input::Ignore { entry, reason } => Line::from(vec![
                key(&format!("ignore {entry} · reason: ")),
                Span::raw(format!("{reason}▏")),
                Span::styled("   Enter save · Esc cancel", Style::new().fg(Color::DarkGray)),
            ]),
            Input::None => {
                if let Some(s) = &self.scan {
                    return Line::from(Span::styled(format!("scanning… {}s", s.since.elapsed().as_secs()), Style::new().fg(Color::Yellow)));
                }
                if !self.status.is_empty() {
                    return Line::from(vec![Span::raw(self.status.clone()), Span::styled("   (q quit)", Style::new().fg(Color::DarkGray))]);
                }
                let mut spans = vec![];
                for (k, what) in [("q", "quit"), ("tab", "pane"), ("↑↓", "move"), ("/", "filter"), ("s", "severity"), ("r", "rescan"), ("y", "copy fix"), ("i", "ignore"), ("I", "ignore pkg")] {
                    spans.push(key(k));
                    spans.push(Span::raw(format!(" {what}  ")));
                }
                Line::from(spans)
            }
        }
    }

    fn tilde(&self, p: &str) -> String {
        match p.strip_prefix(&self.home) {
            Some(rest) if !self.home.is_empty() && (rest.is_empty() || rest.starts_with('/')) => format!("~{rest}"),
            _ => p.to_string(),
        }
    }
}

// ---------------------------------------------------------------- helpers

fn sev_style(s: Severity) -> Style {
    Style::new().fg(match s {
        Severity::Fatal | Severity::Error => Color::Red,
        Severity::Warning => Color::Yellow,
        Severity::Info => Color::Blue,
    })
}

fn sev_letter(s: Severity) -> &'static str {
    match s {
        Severity::Fatal => "F",
        Severity::Error => "E",
        Severity::Warning => "W",
        Severity::Info => "I",
    }
}

/// Last two path components: enough to tell projects apart in the "all" list.
fn short_path(p: &str) -> String {
    let parts: Vec<&str> = p.trim_end_matches('/').rsplit('/').take(2).collect();
    parts.into_iter().rev().collect::<Vec<_>>().join("/")
}

fn last_line(s: &str) -> String {
    s.lines().map(str::trim).rfind(|l| !l.is_empty()).unwrap_or_default().to_string()
}

/// "5 min ago" for an RFC 3339 time.
fn age(rfc3339: &str) -> String {
    let Ok(t) = time::OffsetDateTime::parse(rfc3339, &time::format_description::well_known::Rfc3339) else { return "at an unknown time".into() };
    let s = (time::OffsetDateTime::now_utc() - t).whole_seconds().max(0);
    match s {
        0..60 => "just now".into(),
        60..3600 => format!("{} min ago", s / 60),
        3600..86400 => format!("{} h ago", s / 3600),
        _ => format!("{} day(s) ago", s / 86400),
    }
}

/// Copies to the clipboard: the platform tool, else OSC 52 (the terminal's clipboard;
/// also works over SSH in most terminals). Returns what happened.
fn copy(text: &str) -> &'static str {
    let tools: &[(&str, &[&str])] = &[("pbcopy", &[]), ("wl-copy", &[]), ("xclip", &["-selection", "clipboard"]), ("xsel", &["--clipboard", "--input"])];
    let local_display = cfg!(target_os = "macos") || std::env::var_os("WAYLAND_DISPLAY").is_some() || std::env::var_os("DISPLAY").is_some();
    if local_display && tools.iter().any(|(c, a)| util::pipe_to(c, a, text.as_bytes(), Duration::from_secs(2))) {
        return "copied";
    }
    let mut out = std::io::stdout();
    let _ = write!(out, "\x1b]52;c;{}\x07", base64(text.as_bytes()));
    let _ = out.flush();
    "sent to the terminal clipboard"
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            s.push(if i <= c.len() { T[(n >> (18 - 6 * i)) as usize & 63] as char } else { '=' });
        }
    }
    s
}

// ---------------------------------------------------------------- ignore file

/// Writes the whole `[scan] ignore` list: an array in a later config file replaces the
/// earlier ones, so entries from other files are carried over. Comments (reasons) already
/// in the file are kept; `entry` gets `note`.
fn write_ignores(path: &Path, list: &[String], entry: &str, note: &str) -> Result<()> {
    let mut notes: HashMap<String, String> = std::fs::read_to_string(path).map(|s| parse_notes(&s)).unwrap_or_default();
    notes.insert(entry.to_string(), note.to_string());
    let mut out = String::from(
        "# Written by `secpipe ui` (keys i / I). This list replaces [scan] ignore from earlier\n\
         # config files, so it repeats their entries. Edit freely; comments are kept.\n[scan]\nignore = [\n",
    );
    for e in list {
        let lit = toml::Value::String(e.clone()).to_string();
        match notes.get(e) {
            Some(n) => out.push_str(&format!("    {lit}, # {}\n", n.replace('\n', " "))),
            None => out.push_str(&format!("    {lit},\n")),
        }
    }
    out.push_str("]\n");
    out.parse::<toml::Table>().context("generated an invalid file")?;
    let dir = path.parent().context("no directory")?;
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let tmp = dir.join(format!(".{IGNORE_FILE}.tmp"));
    std::fs::write(&tmp, out).with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("writing {}", path.display()))
}

/// `"entry", # note` lines → entry → note.
fn parse_notes(file: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for line in file.lines().map(str::trim) {
        if !line.starts_with('"') {
            continue;
        }
        // end of the basic string: the first unescaped quote after the opening one
        let mut end = None;
        let mut esc = false;
        for (i, c) in line.char_indices().skip(1) {
            match c {
                _ if esc => esc = false,
                '\\' => esc = true,
                '"' => {
                    end = Some(i);
                    break;
                }
                _ => {}
            }
        }
        let Some(end) = end else { continue };
        let Ok(t) = format!("v = {}", &line[..=end]).parse::<toml::Table>() else { continue };
        let Some(key) = t.get("v").and_then(|v| v.as_str()) else { continue };
        let rest = line[end + 1..].trim_start().trim_start_matches(',').trim_start();
        if let Some(note) = rest.strip_prefix('#').map(str::trim).filter(|n| !n.is_empty()) {
            out.insert(key.to_string(), note.to_string());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    fn sample() -> View {
        serde_json::from_str(
            r#"{"agent_version":"0.6.0","host":"dev","started_at":"2026-01-01T00:00:00Z","duration_ms":1200,
            "roots":["/p"],"vulns_source":"trivy","projects":[
              {"path":"/p/shop","repo":"github.com/acme/shop","subdir":"","kinds":["laravel"],"packages":[{"type":"composer"}],
               "findings":[
                 {"check":"apps","key":"laravel-debug:/p/shop","severity":"error","title":"APP_DEBUG is on","details":"x\nFix: set APP_DEBUG=false"},
                 {"check":"vulns","key":"/p/shop:composer/guzzlehttp/guzzle","severity":"warning","title":"guzzle 7.4.0: 1 vulnerability","details":"Fix: composer update guzzlehttp/guzzle --with-all-dependencies"}]},
              {"path":"/p/api","kinds":["python"],"findings":[
                 {"check":"vulns","key":"/p/api:pypi/jinja2","severity":"info","title":"jinja2 3.0.0: 1 vulnerability","details":"","unknown":1}]},
              {"path":"/p/ok","kinds":["rust"],"findings":[]}],
            "errors":[],"truncated":false,"future_field":true}"#,
        )
        .unwrap()
    }

    fn key(c: KeyCode) -> KeyEvent {
        KeyEvent::new(c, KeyModifiers::NONE)
    }

    #[test]
    fn rows_filter_and_ignore() {
        let dir = std::env::temp_dir().join(format!("secpipe-ui-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut app = App::new(vec!["npm/left-pad".into()], dir.join(IGNORE_FILE));
        app.load(sample());
        assert_eq!(app.rows().len(), 3);
        assert_eq!(app.selected().unwrap().1.severity, Severity::Error);
        app.key(key(KeyCode::Char('s')));
        assert_eq!(app.rows().len(), 2, "warning and worse");
        app.key(key(KeyCode::Char('s')));
        app.key(key(KeyCode::Char('s')));
        for c in "/guzzle".chars() {
            app.key(key(KeyCode::Char(c)));
        }
        app.key(key(KeyCode::Enter));
        assert_eq!(app.rows().len(), 1);
        let (_, f) = app.selected().unwrap();
        assert_eq!(f.package(), Some("composer/guzzlehttp/guzzle"));
        assert!(f.fix().unwrap().starts_with("composer update"));
        // I: ignore the package everywhere, with a reason
        app.key(key(KeyCode::Char('I')));
        for c in "dev only".chars() {
            app.key(key(KeyCode::Char(c)));
        }
        app.key(key(KeyCode::Enter));
        assert_eq!(app.rows().len(), 0, "{}", app.status);
        let written = std::fs::read_to_string(dir.join(IGNORE_FILE)).unwrap();
        let t: toml::Table = written.parse().unwrap();
        let list: Vec<&str> = t["scan"]["ignore"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
        assert_eq!(list, ["npm/left-pad", "composer/guzzlehttp/guzzle"]);
        assert!(written.contains("\"composer/guzzlehttp/guzzle\", # dev only ("));
        // the next write keeps the earlier reason
        app.key(key(KeyCode::Esc));
        app.key(key(KeyCode::Char('i')));
        app.key(key(KeyCode::Enter));
        let again = std::fs::read_to_string(dir.join(IGNORE_FILE)).unwrap();
        assert!(again.contains("# dev only ("), "{again}");
        assert!(again.contains("\"laravel-debug:/p/shop\", # added "), "{again}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn notes_roundtrip() {
        let n = parse_notes("[scan]\nignore = [\n  \"a\\\"b, #c\", # why # not\n  \"plain\",\n]\n");
        assert_eq!(n.get("a\"b, #c").map(String::as_str), Some("why # not"));
        assert!(!n.contains_key("plain"));
        assert_eq!(base64(b"secpipe"), "c2VjcGlwZQ==");
        assert_eq!(base64(b"ab"), "YWI=");
        assert_eq!(short_path("/home/me/projects/shop/"), "projects/shop");
    }

    #[test]
    fn renders() {
        let mut app = App::new(vec![], PathBuf::from("/nonexistent/x.toml"));
        app.load(sample());
        let mut term = Terminal::new(TestBackend::new(110, 30)).unwrap();
        term.draw(|f| app.draw(f)).unwrap();
        let screen: String = term.backend().buffer().content().iter().map(|c| c.symbol()).collect();
        for want in ["All projects", "/p/shop", "APP_DEBUG is on", "1 error", "Fix: set APP_DEBUG=false", "vulnerabilities: trivy"] {
            assert!(screen.contains(want), "missing {want:?}");
        }
        // project with no findings, then the summary of an empty selection
        app.focus = Focus::Projects;
        app.move_by(3);
        term.draw(|f| app.draw(f)).unwrap();
        let screen: String = term.backend().buffer().content().iter().map(|c| c.symbol()).collect();
        assert!(screen.contains("No findings."));
    }
}
