//! The live TUI: ranked CPU/IO/mem panels, a blocked-process callout, and
//! a suspicious-process panel, refreshed roughly once a second. Built with
//! `ratatui` + `crossterm`.

use crate::collector::Sampler;
use crate::explain;
use crate::hidden;
use crate::metrics::ProcessMetrics;
use crate::proc::fd;
use crate::rank;
use crate::suspicious::{self, SuspicionFinding};
use crossterm::event::{self, Event, KeyCode};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph};
use ratatui::Terminal;
use std::collections::HashSet;
use std::io;
use std::time::Duration;

const REFRESH_INTERVAL: Duration = Duration::from_millis(1000);

pub fn run(top_n: usize) {
    if let Err(e) = run_inner(top_n) {
        eprintln!("culprit: TUI error: {e}");
        std::process::exit(1);
    }
}

fn run_inner(top_n: usize) -> io::Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut sampler = Sampler::default();
    let result = event_loop(&mut terminal, &mut sampler, top_n);

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    result
}

fn event_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    sampler: &mut Sampler,
    top_n: usize,
) -> io::Result<()> {
    loop {
        let metrics = sampler.tick();
        let tcp_sockets = crate::process::read_tcp_sockets();
        let home_dir = std::env::var("HOME").ok();
        let suspicious: Vec<SuspicionFinding> = metrics
            .iter()
            .filter_map(|m| suspicious::evaluate(m, &tcp_sockets, home_dir.as_deref()))
            .collect();

        let mut claimed: HashSet<u64> = HashSet::new();
        let mut permission_gaps = 0usize;
        for m in &metrics {
            if m.socket_inodes.is_empty() && !fd::fd_dir_accessible(m.pid) {
                permission_gaps += 1;
            }
            claimed.extend(&m.socket_inodes);
        }
        let orphan_report = hidden::build_report(&claimed, &tcp_sockets, permission_gaps);

        terminal.draw(|f| draw(f, &metrics, &suspicious, top_n, orphan_report.orphans.len()))?;

        if event::poll(REFRESH_INTERVAL)? {
            if let Event::Key(key) = event::read()? {
                if matches!(key.code, KeyCode::Char('q') | KeyCode::Esc)
                    || (key.code == KeyCode::Char('c')
                        && key.modifiers.contains(event::KeyModifiers::CONTROL))
                {
                    return Ok(());
                }
            }
        }
    }
}

fn panel_items<'a>(
    procs: impl IntoIterator<Item = &'a ProcessMetrics>,
    explain_fn: impl Fn(&ProcessMetrics) -> String,
) -> Vec<ListItem<'a>> {
    procs
        .into_iter()
        .map(|p| ListItem::new(explain_fn(p)))
        .collect()
}

fn draw(
    f: &mut ratatui::Frame,
    metrics: &[ProcessMetrics],
    suspicious: &[SuspicionFinding],
    top_n: usize,
    orphan_count: usize,
) {
    let size = f.area();
    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Percentage(45),
            Constraint::Percentage(30),
            Constraint::Percentage(25),
        ])
        .split(size);

    f.render_widget(
        Paragraph::new(Line::from(vec![Span::styled(
            " culprit -- press q to quit ",
            Style::default().add_modifier(Modifier::BOLD),
        )])),
        outer[0],
    );

    let top_row = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(34),
            Constraint::Percentage(33),
            Constraint::Percentage(33),
        ])
        .split(outer[1]);

    let cpu_list = panel_items(rank::top_by_cpu(metrics, top_n), explain::explain_cpu);
    f.render_widget(
        List::new(cpu_list).block(Block::default().borders(Borders::ALL).title("Top CPU")),
        top_row[0],
    );

    let io_list = panel_items(rank::top_by_io(metrics, top_n), explain::explain_io);
    f.render_widget(
        List::new(io_list).block(Block::default().borders(Borders::ALL).title("Top Disk I/O")),
        top_row[1],
    );

    let mem_list = panel_items(rank::top_by_mem(metrics, top_n), explain::explain_mem);
    f.render_widget(
        List::new(mem_list).block(Block::default().borders(Borders::ALL).title("Top Memory")),
        top_row[2],
    );

    let blocked = rank::blocked_processes(metrics);
    let blocked_items: Vec<ListItem> = if blocked.is_empty() {
        vec![ListItem::new("(none)")]
    } else {
        blocked
            .iter()
            .map(|p| {
                ListItem::new(explain::explain_blocked(p)).style(Style::default().fg(Color::Yellow))
            })
            .collect()
    };
    f.render_widget(
        List::new(blocked_items).block(
            Block::default()
                .borders(Borders::ALL)
                .title("Blocked Processes (D state / disk-wait)"),
        ),
        outer[2],
    );

    let susp_items: Vec<ListItem> = if suspicious.is_empty() {
        vec![ListItem::new("(none)")]
    } else {
        suspicious
            .iter()
            .map(|finding| {
                let style = match finding.level {
                    suspicious::SuspicionLevel::High => Style::default().fg(Color::Red),
                    suspicious::SuspicionLevel::Medium => Style::default().fg(Color::Yellow),
                    suspicious::SuspicionLevel::Low => Style::default().fg(Color::Gray),
                };
                ListItem::new(explain::explain_suspicious(finding)).style(style)
            })
            .collect()
    };
    let title = if orphan_count > 0 {
        format!("Suspicious Processes (heuristic) -- {orphan_count} unattributed socket(s)")
    } else {
        "Suspicious Processes (heuristic, not a verdict)".to_string()
    };
    f.render_widget(
        List::new(susp_items).block(Block::default().borders(Borders::ALL).title(title)),
        outer[3],
    );
}
