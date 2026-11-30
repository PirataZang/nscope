//! Tela Resultados: execuções · hosts à esquerda; à direita o resumo do host, a tabela de
//! portas (com versão) e os detalhes do host ou da porta, que rolam.

use super::{block, heading, inner, kv_lines};
use crate::app::{App, Hit, Pane};
use crate::nmap::distro;
use crate::nmap::knowledge::{self, Risk};
use crate::nmap::xml::{Host, Port, Script};
use crate::util::{human_duration, truncate};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Margin, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Scrollbar, ScrollbarOrientation, ScrollbarState, Wrap};
use unicode_width::UnicodeWidthStr;

fn state_style(app: &App, st: &str) -> Style {
    let t = &app.theme;
    match st {
        "open" => t.ok(),
        "closed" => t.err(),
        "filtered" | "unfiltered" | "open|filtered" | "closed|filtered" => t.warn(),
        _ => t.normal(),
    }
}

/// Bloco com a borda destacada e a marca ◂ quando o painel tem o foco.
fn panel(app: &App, title: &str, focus: bool) -> ratatui::widgets::Block<'static> {
    let t = app.theme;
    block(&t, &format!("{title}{}", if focus { " ◂" } else { "" })).border_style(if focus {
        t.accent()
    } else {
        t.border()
    })
}

/// Estado da porta em português, no plural quando preciso ("2 abertas").
fn state_pt(st: &str, n: usize) -> String {
    let base = match st {
        "open" => "aberta",
        "closed" => "fechada",
        "filtered" => "filtrada",
        "unfiltered" => "não filtrada",
        "open|filtered" => "aberta|filtrada",
        "closed|filtered" => "fechada|filtrada",
        other => return format!("{n} {other}"),
    };
    if n == 1 {
        format!("1 {base}")
    } else {
        let plural: Vec<String> = base.split('|').map(|w| format!("{w}s")).collect();
        format!("{n} {}", plural.join("|"))
    }
}

/// Tipo de aparelho do nmap (osclass type / devicetype) em português; desconhecidos ficam como vêm.
fn device_pt(s: &str) -> String {
    match s {
        "general purpose" => "uso geral",
        "router" => "roteador",
        "broadband router" => "roteador de banda larga",
        "WAP" => "ponto de acesso Wi-Fi",
        "printer" => "impressora",
        "phone" => "telefone",
        "VoIP phone" => "telefone VoIP",
        "VoIP adapter" => "adaptador VoIP",
        "media device" => "aparelho de mídia",
        "storage-misc" => "armazenamento",
        "game console" => "videogame",
        "specialized" => "especializado",
        "power-device" => "aparelho de energia",
        "security-misc" => "segurança",
        "terminal server" => "servidor de terminais",
        "load balancer" => "balanceador de carga",
        other => other,
    }
    .to_string()
}

/// "2,1 ms" a partir de microssegundos.
fn ms(us: u64) -> String {
    format!("{:.1} ms", us as f64 / 1000.0).replace('.', ",")
}

/// Histórico de execuções da sessão: uma linha por execução, a escolhida em destaque.
fn draw_runs(f: &mut Frame, app: &mut App, area: Rect) {
    let t = app.theme;
    let focus = app.pane == Pane::Runs;
    f.render_widget(
        panel(app, &format!("Execuções ({})", app.history.len()), focus),
        area,
    );
    let i = inner(area);
    app.hits.push((i, Hit::Panel(Pane::Runs)));
    let w = i.width as usize;
    let off =
        super::widgets::list::scroll_offset(0, app.hist_i, i.height as usize, app.history.len());
    let mut lines = Vec::new();
    for (n, e) in app
        .history
        .iter()
        .enumerate()
        .skip(off)
        .take(i.height as usize)
    {
        app.hits.push((
            Rect {
                x: i.x,
                y: i.y + (n - off) as u16,
                width: i.width,
                height: 1,
            },
            Hit::Exec(n),
        ));
        let (icon, st) = if e.status == "concluído" {
            ("✔", t.ok())
        } else if e.status == "cancelado" {
            ("■", t.warn())
        } else if e.status.starts_with("falhou") {
            ("✘", t.err())
        } else if e.status.starts_with("aberto") {
            ("◇", t.accent())
        } else {
            ("⚠", t.warn())
        };
        let clock = e.clock();
        let cmd = e.command.strip_prefix("nmap ").unwrap_or(&e.command);
        let txt = truncate(
            &format!("{:>2} {} {icon} {cmd}", n + 1, clock.get(..5).unwrap_or("")),
            w,
        );
        let cur = n == app.hist_i;
        lines.push(if cur && focus {
            let pad = w.saturating_sub(txt.width());
            Line::styled(format!("{txt}{}", " ".repeat(pad)), t.selected())
        } else if cur {
            Line::styled(txt, t.accent())
        } else {
            Line::from(vec![Span::styled(
                txt,
                if icon == "✔" { t.normal() } else { st },
            )])
        });
    }
    f.render_widget(Paragraph::new(lines), i);
}

pub fn draw(f: &mut Frame, app: &mut App, area: Rect) {
    let t = app.theme;
    if app.history.is_empty() && app.result.is_none() {
        f.render_widget(block(&t, "Resultados"), area);
        f.render_widget(
            Paragraph::new(crate::i18n::NO_RESULTS).wrap(Wrap { trim: false }),
            inner(area),
        );
        return;
    }
    let warn = app.result.as_ref().is_some_and(|r| !r.warnings.is_empty());
    let [head, rest] = Layout::vertical([
        Constraint::Length(if warn { 3 } else { 2 }),
        Constraint::Min(5),
    ])
    .areas(area);
    let [left, right] =
        Layout::horizontal([Constraint::Percentage(32), Constraint::Min(30)]).areas(rest);
    let hosts = if app.history.is_empty() {
        left
    } else {
        let h = (app.history.len() as u16 + 2).min((left.height / 3).max(4));
        let [runs, hosts] =
            Layout::vertical([Constraint::Length(h), Constraint::Min(3)]).areas(left);
        draw_runs(f, app, runs);
        hosts
    };
    let n = app.history.len();
    let save_hint = format!(
        "· s salva o histórico ({n} execuç{}) em {}",
        if n == 1 { "ão" } else { "ões" },
        app.save_dir.display()
    );
    let Some(res) = app.result.clone() else {
        // execução sem resultado (cancelada, falhou, só informação)
        let e = &app.history[app.hist_i.min(n - 1)];
        let msg = vec![
            Line::from(vec![
                Span::styled(format!(" Execução {} · ", app.hist_i + 1), t.normal()),
                Span::styled(truncate(&e.command, head.width as usize / 2), t.dim()),
            ]),
            Line::styled(
                truncate(&format!(" {save_hint}"), head.width as usize),
                t.dim(),
            ),
        ];
        f.render_widget(Paragraph::new(msg), head);
        f.render_widget(block(&t, "Hosts"), hosts);
        f.render_widget(block(&t, "Resultado"), right);
        f.render_widget(
            Paragraph::new(vec![
                Line::styled(format!("Esta execução terminou como: {}.", e.status), t.warn()),
                Line::raw(""),
                Line::raw("Ela não gerou hosts nem portas. A saída do nmap fica guardada no histórico e vai junto quando você salvar (s)."),
                Line::raw(""),
                Line::styled("← escolha outra execução na lista", t.dim()),
            ])
            .wrap(Wrap { trim: false }),
            inner(right),
        );
        return;
    };
    let dur = res
        .duration_secs
        .map_or(String::new(), |d| format!(" · {d:.1} s"));
    let mut hl = vec![
        Line::from(vec![
            Span::styled(
                format!(
                    " {} hosts ({} ligados){dur} · ",
                    res.hosts_total.max(res.hosts.len() as u32),
                    res.hosts_up
                ),
                t.normal(),
            ),
            Span::styled(
                truncate(&res.command, head.width.saturating_sub(40) as usize),
                t.dim(),
            ),
        ]),
        Line::from(vec![
            Span::styled(
                if app.only_open {
                    " ✔ só abertas (o) "
                } else {
                    " ☐ só abertas (o) "
                },
                t.accent(),
            ),
            Span::styled(
                truncate(&save_hint, (head.width as usize).saturating_sub(20)),
                t.dim(),
            ),
        ]),
    ];
    if let Some(w) = res.warnings.first() {
        hl.push(Line::styled(
            format!(" ⚠ {}", truncate(w, head.width as usize - 5)),
            t.warn(),
        ));
    }
    f.render_widget(Paragraph::new(hl), head);

    // hosts
    let hi = app.host_i.min(res.hosts.len().saturating_sub(1));
    f.render_widget(panel(app, "Hosts", app.pane == Pane::Hosts), hosts);
    let i = inner(hosts);
    app.hits.push((i, Hit::Panel(Pane::Hosts)));
    let off = super::widgets::list::scroll_offset(0, hi, i.height as usize, res.hosts.len());
    let lines: Vec<Line> = res
        .hosts
        .iter()
        .enumerate()
        .skip(off)
        .take(i.height as usize)
        .map(|(n, h)| {
            app.hits.push((
                Rect {
                    x: i.x,
                    y: i.y + (n - off) as u16,
                    width: i.width,
                    height: 1,
                },
                Hit::Host(n),
            ));
            let name = if h.hostname.is_empty() {
                h.address.clone()
            } else {
                format!("{} {}", h.address, h.hostname)
            };
            let os = h.os_short();
            let right = if os.is_empty() || i.width < 30 {
                format!("{} ab.", h.open_count())
            } else {
                format!("{} {} ab.", truncate(&os, 9), h.open_count())
            };
            let dot = if h.is_up() { "● " } else { "○ " };
            let room = (i.width as usize).saturating_sub(right.width() + 3);
            let txt = format!("{dot}{:<room$} {right}", truncate(&name, room));
            Line::styled(
                txt,
                if n == hi && app.pane == Pane::Hosts {
                    t.selected()
                } else if n == hi {
                    t.accent()
                } else if h.is_up() {
                    t.normal()
                } else {
                    t.dim()
                },
            )
        })
        .collect();
    f.render_widget(Paragraph::new(lines), i);

    let Some(host) = res.hosts.get(hi) else {
        return;
    };
    let plist: Vec<&Port> = host
        .ports
        .iter()
        .filter(|p| !app.only_open || p.is_open())
        .collect();
    let pi = app.port_i.min(plist.len().saturating_sub(1));

    // à direita: resumo fixo do host, portas e detalhes
    let mut card = host_card(app, host);
    if right.height < 24 {
        card.truncate(2); // telas baixas: a contagem de portas já aparece na tabela
    }
    let card_h = card.len() as u16 + 2;
    let ports_need = (plist.len().max(1) + 1 + host.hidden.len().min(1) + 2) as u16;
    let ports_h = ports_need
        .min(right.height.saturating_sub(card_h) / 2)
        .max(4);
    let [card_area, ports, det] = Layout::vertical([
        Constraint::Length(card_h),
        Constraint::Length(ports_h),
        Constraint::Min(4),
    ])
    .areas(right);
    f.render_widget(block(&t, "Host"), card_area);
    f.render_widget(Paragraph::new(card), inner(card_area));

    // portas
    f.render_widget(panel(app, "Portas", app.pane == Pane::Ports), ports);
    let i = inner(ports);
    app.hits.push((i, Hit::Panel(Pane::Ports)));
    let w = i.width as usize;
    let c1 = 9usize;
    let c2 = 15usize.min(w / 3);
    let c3 = 14usize.min(w / 3);
    let mut lines = vec![Line::styled(
        format!("{:<c1$}{:<c2$}{:<c3$}VERSÃO", "PORTA", "ESTADO", "SERVIÇO"),
        t.dim(),
    )];
    if plist.is_empty() {
        lines.push(Line::styled(
            if host.ports.is_empty() {
                "Nenhuma porta listada para este host."
            } else {
                "Nenhuma porta aberta (o mostra todas)."
            },
            t.dim(),
        ));
    }
    let hidden: Vec<String> = host
        .hidden
        .iter()
        .map(|x| {
            format!(
                "Não exibidas: {} ({})",
                state_pt(&x.state, x.count as usize),
                x.reason
            )
        })
        .collect();
    let room = (i.height as usize).saturating_sub(1 + hidden.len().min(1));
    let off = super::widgets::list::scroll_offset(0, pi, room, plist.len());
    for (n, p) in plist.iter().enumerate().skip(off).take(room) {
        app.hits.push((
            Rect {
                x: i.x,
                y: i.y + 1 + (n - off) as u16,
                width: i.width,
                height: 1,
            },
            Hit::Port(n),
        ));
        let left = format!("{:<c1$}", format!("{}/{}", p.number, p.protocol));
        let st = format!("{:<c2$}", truncate(&p.state, c2 - 1));
        // "?" como no nmap: nome deduzido só pelo número da porta
        let name = format!("{}{}", p.service, if p.guessed { "?" } else { "" });
        let sv = format!("{:<c3$}", truncate(&name, c3 - 1));
        let ver = truncate(&p.version_text(), w.saturating_sub(c1 + c2 + c3));
        let chosen =
            n == pi && (app.pane == Pane::Ports || (app.pane == Pane::Detail && app.detail_port));
        if chosen && app.pane == Pane::Ports {
            lines.push(Line::styled(
                truncate(&format!("{left}{st}{sv}{ver}"), w),
                t.selected(),
            ));
        } else {
            lines.push(Line::from(vec![
                Span::styled(left, if chosen { t.accent() } else { t.normal() }),
                Span::styled(st, state_style(app, &p.state)),
                Span::raw(sv),
                Span::styled(
                    ver,
                    if p.version_text().is_empty() {
                        t.dim()
                    } else {
                        t.normal()
                    },
                ),
            ]));
        }
    }
    if let Some(h) = hidden.first() {
        lines.push(Line::styled(truncate(h, w), t.dim()));
    }
    f.render_widget(Paragraph::new(lines), i);

    // detalhes (rolam)
    let port_mode = app.detail_port && !plist.is_empty();
    let lines = if port_mode {
        port_detail(app, plist[pi])
    } else {
        host_detail(
            app,
            host,
            &res.scripts,
            det.width.saturating_sub(3) as usize,
        )
    };
    let focus = app.pane == Pane::Detail;
    let what = if port_mode {
        format!("Porta {}/{}", plist[pi].number, plist[pi].protocol)
    } else {
        "Detalhes do host".to_string()
    };
    let di = inner(det);
    let text_area = Rect {
        width: di.width.saturating_sub(1),
        ..di
    };
    let para = Paragraph::new(lines).wrap(Wrap { trim: false });
    let max = para
        .line_count(text_area.width)
        .saturating_sub(text_area.height as usize);
    app.detail_scroll = app.detail_scroll.min(max);
    let hint = match (focus, max > 0) {
        (true, true) => " (↑↓ rola · ← volta)",
        (true, false) => " (← volta)",
        (false, true) => " (Enter lê · roda do mouse rola)",
        (false, false) => "",
    };
    f.render_widget(panel(app, &format!("{what}{hint}"), focus), det);
    app.hits.push((di, Hit::Panel(Pane::Detail)));
    f.render_widget(para.scroll((app.detail_scroll as u16, 0)), text_area);
    if max > 0 {
        f.render_stateful_widget(
            Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .begin_symbol(None)
                .end_symbol(None)
                .track_symbol(Some("│"))
                .thumb_symbol("█"),
            det.inner(Margin {
                vertical: 1,
                horizontal: 0,
            }),
            &mut ScrollbarState::new(max).position(app.detail_scroll),
        );
    }
}

/// Resumo fixo do host (sempre visível): nome, estado, SO e contagem de portas por estado.
fn host_card(app: &App, h: &Host) -> Vec<Line<'static>> {
    let t = &app.theme;
    let name = if h.hostname.is_empty() {
        h.address.clone()
    } else {
        format!("{} ({})", h.hostname, h.address)
    };
    let mut l1 = vec![
        Span::styled(name, t.bold()),
        Span::styled(
            if h.is_up() {
                " · ● ligado"
            } else {
                " · ○ desligado"
            },
            if h.is_up() { t.ok() } else { t.dim() },
        ),
    ];
    if let Some(us) = h.srtt_us {
        l1.push(Span::styled(format!(" · {}", ms(us)), t.dim()));
    }
    if let Some(d) = h.distance {
        let s = if d == 1 { "salto" } else { "saltos" };
        l1.push(Span::styled(format!(" · {d} {s}"), t.dim()));
    }
    let mut l2 = vec![Span::styled("SO ", t.dim())];
    let (svc_os, devices) = h.service_hints();
    match (h.os.first(), svc_os.first()) {
        (Some(o), _) => {
            l2.push(Span::raw(o.name.clone()));
            l2.push(Span::styled(format!(" ({}%)", o.accuracy), t.dim()));
        }
        (None, Some(s)) => {
            l2.push(Span::raw(s.clone()));
            l2.push(Span::styled(" (indicado pelos serviços)", t.dim()));
        }
        (None, None) => l2.push(Span::styled("não detectado (ligue -O)", t.dim())),
    }
    // a distro: pelo banner (mais preciso) ou as que usavam o kernel estimado
    let mut c =
        h.os.first()
            .map(|o| distro::candidates(&o.name, &o.generation))
            .unwrap_or_default();
    if let Some((d, _)) = distro::from_banners(&h.ports) {
        l2.push(Span::raw(format!(" · {d}")));
        l2.push(Span::styled(" (pelo banner)", t.dim()));
        // banner sem versão ("Ubuntu"): o kernel estreita quais versões dessa distro
        c.retain(|(g, _)| !d.chars().any(|x| x.is_ascii_digit()) && g.starts_with(d.as_str()));
    }
    if !c.is_empty() {
        l2.push(Span::styled(
            format!(" · kernel de: {}", distro::summary(&c)),
            t.dim(),
        ));
    }
    if let Some(d) = devices.first() {
        l2.push(Span::styled(
            format!(" · aparelho: {}", device_pt(d)),
            t.dim(),
        ));
    }
    if let Some((secs, _)) = h.uptime {
        l2.push(Span::styled(
            format!(" · ligado há {}", human_duration(secs)),
            t.dim(),
        ));
    }
    let mut counts: Vec<(String, usize)> = Vec::new();
    for p in &h.ports {
        match counts.iter_mut().find(|(s, _)| *s == p.state) {
            Some(c) => c.1 += 1,
            None => counts.push((p.state.clone(), 1)),
        }
    }
    let mut parts: Vec<String> = counts.iter().map(|(s, n)| state_pt(s, *n)).collect();
    parts.extend(
        h.hidden
            .iter()
            .map(|x| format!("{} ocultas", state_pt(&x.state, x.count as usize))),
    );
    let versions = h
        .ports
        .iter()
        .filter(|p| !p.version_text().is_empty())
        .count();
    if versions > 0 {
        parts.push(format!("{versions} com versão"));
    }
    let l3 = vec![
        Span::styled("Portas ", t.dim()),
        Span::raw(if parts.is_empty() {
            "nenhuma".to_string()
        } else {
            parts.join(" · ")
        }),
    ];
    // uma linha por item; o que não cabe é cortado (o detalhe completo fica embaixo)
    vec![Line::from(l1), Line::from(l2), Line::from(l3)]
}

fn script_lines(t: &crate::ui::theme::Theme, list: &[Script], v: &mut Vec<Line<'static>>) {
    for s in list {
        v.push(Line::styled(s.id.clone(), t.flag()));
        v.extend(
            s.output
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(|l| Line::styled(format!("  {l}"), t.dim())),
        );
    }
}

fn host_detail(app: &App, h: &Host, run_scripts: &[Script], w: usize) -> Vec<Line<'static>> {
    let t = &app.theme;
    let key = |s: &str| vec![Span::styled(s.to_string(), t.dim())];
    let mut v: Vec<Line<'static>> = Vec::new();

    v.push(heading(t, "Sistema operacional", false));
    let (svc_os, devices) = h.service_hints();
    if h.os.is_empty() && svc_os.is_empty() {
        v.push(Line::styled(
            "Não detectado. Ligue -O (Configurar › Serviços e SO) para estimar; -sV também revela o SO de alguns serviços.",
            t.dim(),
        ));
    }
    let mut rows = Vec::new();
    for o in &h.os {
        let mut info: Vec<String> = [&o.family, &o.generation]
            .iter()
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect();
        if !o.kind.is_empty() {
            info.push(device_pt(&o.kind));
        }
        info.extend(o.cpe.iter().cloned());
        let mut val = vec![Span::raw(o.name.clone())];
        if !info.is_empty() {
            val.push(Span::styled(format!(" · {}", info.join(" · ")), t.dim()));
        }
        rows.push((
            vec![Span::styled(format!("{}%", o.accuracy), t.flag())],
            val,
        ));
    }
    if !svc_os.is_empty() {
        rows.push((key("Pelos serviços"), vec![Span::raw(svc_os.join(", "))]));
    }
    if let Some((d, from)) = distro::from_banners(&h.ports) {
        rows.push((
            key("Distro"),
            vec![
                Span::styled(d, t.bold()),
                Span::styled(format!(" · pelo {from}"), t.dim()),
            ],
        ));
    }
    if !devices.is_empty() {
        let d: Vec<String> = devices.iter().map(|d| device_pt(d)).collect();
        rows.push((key("Aparelho"), vec![Span::raw(d.join(", "))]));
    }
    if let Some((secs, boot)) = &h.uptime {
        let since = if boot.is_empty() {
            String::new()
        } else {
            format!(" (último boot: {boot})")
        };
        rows.push((
            key("Ligado há"),
            vec![Span::raw(format!(
                "{}{since} · estimado",
                human_duration(*secs)
            ))],
        ));
    }
    v.extend(kv_lines(&rows, w, 16));
    if let Some(o) = h.os.first() {
        let c = distro::candidates(&o.name, &o.generation);
        if !c.is_empty() {
            v.push(Line::raw(""));
            v.push(Line::styled(
                format!("Distros que usavam esse kernel ({}):", o.name),
                t.normal(),
            ));
            let rows: Vec<_> = c
                .iter()
                .map(|(d, list)| {
                    let vs: Vec<String> = list.iter().map(|(v, k)| format!("{v} ({k})")).collect();
                    (
                        vec![Span::styled(d.to_string(), t.flag())],
                        vec![Span::raw(vs.join(" · "))],
                    )
                })
                .collect();
            v.extend(kv_lines(&rows, w, 24));
        }
        v.push(Line::styled(
            "A % é a confiança do nmap em cada palpite. O -O enxerga só o kernel: a distro vem da tabela acima (kernel padrão de cada versão) ou, com mais precisão, do banner dos serviços (-sV).",
            t.dim(),
        ));
    }

    let open: Vec<&Port> = h.ports.iter().filter(|p| p.is_open()).collect();
    if !open.is_empty() {
        v.push(Line::raw(""));
        v.push(heading(t, "Serviços e versões", false));
        let rows: Vec<_> = open
            .iter()
            .map(|p| {
                let ver = p.version_text();
                (
                    vec![Span::styled(
                        format!("{}/{}", p.number, p.protocol),
                        t.flag(),
                    )],
                    vec![
                        Span::raw(format!(
                            "{}{} ",
                            p.service,
                            if p.guessed { "?" } else { "" }
                        )),
                        if ver.is_empty() {
                            Span::styled("(versão desconhecida)", t.dim())
                        } else {
                            Span::raw(ver)
                        },
                    ],
                )
            })
            .collect();
        v.extend(kv_lines(&rows, w, 10));
        if open.iter().all(|p| p.version_text().is_empty()) {
            v.push(Line::styled(
                "Sem versões: ligue -sV para saber qual programa responde em cada porta.",
                t.dim(),
            ));
        }
    }

    v.push(Line::raw(""));
    v.push(heading(t, "Rede", false));
    let mut rows = vec![(
        key("Estado"),
        vec![Span::raw(format!(
            "{}{}",
            if h.is_up() { "ligado" } else { "desligado" },
            if h.reason.is_empty() {
                String::new()
            } else {
                format!(" (resposta: {})", h.reason)
            }
        ))],
    )];
    if !h.mac.is_empty() {
        let vendor = if h.mac_vendor.is_empty() {
            String::new()
        } else {
            format!(" · {}", h.mac_vendor)
        };
        rows.push((key("MAC"), vec![Span::raw(format!("{}{vendor}", h.mac))]));
    }
    if let Some(us) = h.srtt_us {
        rows.push((key("Latência"), vec![Span::raw(ms(us))]));
    }
    if let Some(d) = h.distance {
        let s = if d == 1 { "salto" } else { "saltos" };
        rows.push((
            key("Distância"),
            vec![Span::raw(format!("{d} {s} de rede"))],
        ));
    }
    v.extend(kv_lines(&rows, w, 16));

    if !h.hops.is_empty() {
        v.push(Line::raw(""));
        v.push(heading(t, "Rota", false));
        for hop in &h.hops {
            let name = if hop.host.is_empty() {
                hop.address.clone()
            } else {
                format!("{} ({})", hop.host, hop.address)
            };
            v.push(Line::raw(format!(
                "{:>2}. {name} · {} ms",
                hop.ttl, hop.rtt
            )));
        }
    }
    if !h.scripts.is_empty() {
        v.push(Line::raw(""));
        v.push(heading(t, "Scripts do host", false));
        script_lines(t, &h.scripts, &mut v);
    }
    if !run_scripts.is_empty() {
        v.push(Line::raw(""));
        v.push(heading(t, "Scripts do scan (antes e depois)", false));
        script_lines(t, run_scripts, &mut v);
    }
    v
}

fn port_detail(app: &App, p: &Port) -> Vec<Line<'static>> {
    let t = &app.theme;
    let info = knowledge::port_info(p.number);
    let mut v = vec![Line::styled(
        format!(
            "{}/{} {}{}",
            p.number,
            p.protocol,
            p.service,
            info.map_or(String::new(), |i| format!(" · {}", i.name))
        ),
        t.bold(),
    )];
    v.push(Line::from(vec![
        Span::styled(p.state.clone(), state_style(app, &p.state)),
        Span::raw(" · motivo: "),
        Span::styled(p.reason.clone(), t.flag()),
    ]));
    v.push(Line::raw(""));
    v.push(heading(t, "Significa", false));
    v.push(Line::raw(knowledge::state_help(&p.state)));
    let ver = p.version_text();
    v.push(Line::raw(""));
    v.push(heading(t, "Versão detectada", false));
    if ver.is_empty() {
        v.push(Line::styled(
            if p.guessed {
                "Nenhuma. O nome do serviço (com ?) foi deduzido só pelo número da porta; ligue -sV para confirmar."
            } else {
                "Nenhuma: o serviço não revelou o programa nem a versão."
            },
            t.dim(),
        ));
    } else {
        v.push(Line::raw(format!(
            "{ver}{}",
            if p.tunnel.is_empty() {
                String::new()
            } else {
                format!(" · túnel {}", p.tunnel)
            }
        )));
    }
    if !p.ostype.is_empty() || !p.devicetype.is_empty() {
        let both: Vec<&str> = [p.ostype.as_str(), p.devicetype.as_str()]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect();
        v.push(Line::styled(
            format!("Revela: {}", both.join(" · ")),
            t.dim(),
        ));
    }
    for c in &p.cpe {
        v.push(Line::styled(format!("CPE {c}"), t.dim()));
    }
    if let Some(i) = info {
        v.push(Line::raw(""));
        v.push(heading(t, i.risk.exposure_label(), i.risk != Risk::Info));
        v.push(Line::styled(
            i.text,
            if i.risk == Risk::High {
                t.warn()
            } else {
                t.normal()
            },
        ));
    }
    if !p.scripts.is_empty() {
        v.push(Line::raw(""));
        v.push(heading(t, "Saída dos scripts", false));
        script_lines(t, &p.scripts, &mut v);
    }
    v
}

#[cfg(test)]
mod tests {
    use super::state_pt;

    #[test]
    fn estados_no_plural() {
        assert_eq!(state_pt("open", 1), "1 aberta");
        assert_eq!(state_pt("open", 2), "2 abertas");
        assert_eq!(state_pt("open|filtered", 3), "3 abertas|filtradas");
        assert_eq!(state_pt("unfiltered", 2), "2 não filtradas");
        assert_eq!(state_pt("estranho", 2), "2 estranho");
    }
}
