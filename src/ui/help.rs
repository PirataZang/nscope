//! Tela Ajuda: lista de tópicos à esquerda e o conteúdo do tópico escolhido à direita.

use super::{block, inner, kv_lines, wrap_spans};
use crate::app::{App, Hit};
use crate::i18n::{self, Help};
use crate::nmap::catalog::{self, Choice, Fmt, Kind, Opt, Root, Values};
use crate::nmap::command;
use crate::ui::theme::Theme;
use crate::util::truncate;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Margin, Rect};
use ratatui::style::Modifier;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Scrollbar, ScrollbarOrientation, ScrollbarState};
use unicode_width::UnicodeWidthStr;

pub fn draw(f: &mut Frame, app: &mut App, area: Rect) {
    let t = app.theme;
    let topics = i18n::help();
    let cur = app.cursor().min(topics.len() - 1);
    let left_w = topics.iter().map(|(n, _)| n.width()).max().unwrap_or(10) as u16 + 4;
    let [l, r] = Layout::horizontal([Constraint::Length(left_w), Constraint::Min(30)]).areas(area);

    let body = app.help_body;
    let focus = |on: bool| if on { t.accent() } else { t.border() };
    f.render_widget(block(&t, "Tópicos").border_style(focus(!body)), l);
    let li = inner(l);
    let key = app.list_key();
    let off = super::widgets::list::scroll_offset(
        app.list_offset[key],
        cur,
        li.height as usize,
        topics.len(),
    );
    app.list_offset[key] = off;
    let lines: Vec<Line> = topics
        .iter()
        .enumerate()
        .skip(off)
        .take(li.height as usize)
        .map(|(n, (name, _))| {
            app.hits.push((
                Rect {
                    x: li.x,
                    y: li.y + (n - off) as u16,
                    width: li.width,
                    height: 1,
                },
                Hit::HelpSection(n),
            ));
            let mark = if n == cur && body { "▸" } else { " " };
            let txt = truncate(&format!("{mark}{name}"), li.width as usize);
            if n == cur && !body {
                let pad = (li.width as usize).saturating_sub(txt.width());
                Line::styled(format!("{txt}{}", " ".repeat(pad)), t.selected())
            } else {
                Line::styled(txt, t.normal())
            }
        })
        .collect();
    f.render_widget(Paragraph::new(lines), li);

    let (name, content) = &topics[cur];
    let ri = inner(r);
    let w = ri.width as usize;
    let mut out: Vec<Line> = Vec::new();
    if cur == topics.len() - 1 {
        out.push(match &app.env.nmap {
            Ok(v) => Line::styled(format!("✔ nmap encontrado: {v}"), t.ok()),
            Err(_) => Line::styled("✘ O nmap não foi encontrado no PATH. Instale com:", t.err()),
        });
        out.push(Line::raw(""));
    }
    // itens seguidos formam uma tabela alinhada
    let mut batch: Vec<(Vec<Span<'static>>, Vec<Span<'static>>)> = Vec::new();
    let flush = |batch: &mut Vec<_>, out: &mut Vec<Line<'static>>| {
        if !batch.is_empty() {
            out.extend(kv_lines(batch, w, 24));
            batch.clear();
        }
    };
    for h in content {
        match h {
            Help::Item(k, d) => batch.push((
                vec![Span::styled(k.to_string(), t.flag())],
                vec![Span::raw(d.to_string())],
            )),
            Help::Opt(o) if o.helper => {}
            Help::Opt(o) => {
                flush(&mut batch, &mut out);
                opt_lines(&t, o, w, &mut out);
            }
            other => {
                flush(&mut batch, &mut out);
                match other {
                    Help::Heading(s) => out.push(Line::styled(
                        s.to_uppercase(),
                        t.dim().add_modifier(Modifier::BOLD),
                    )),
                    Help::Para(s) => out.extend(
                        wrap_spans(&[Span::raw(s.to_string())], w)
                            .into_iter()
                            .map(Line::from),
                    ),
                    _ => out.push(Line::raw("")),
                }
            }
        }
    }
    flush(&mut batch, &mut out);

    let max = out.len().saturating_sub(ri.height as usize);
    app.detail_scroll = app.detail_scroll.min(max);
    let title = match (body, max > 0) {
        (true, true) => format!("{} (↑↓ rola · ← tópicos)", name.trim()),
        (true, false) => format!("{} (← tópicos)", name.trim()),
        (false, true) => format!("{} (→ ler · PgDn rola)", name.trim()),
        (false, false) => name.trim().to_string(),
    };
    f.render_widget(block(&t, &title).border_style(focus(body)), r);
    app.hits.push((ri, Hit::HelpBody));
    f.render_widget(
        Paragraph::new(out).scroll((app.detail_scroll as u16, 0)),
        ri,
    );
    if max > 0 {
        f.render_stateful_widget(
            Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .begin_symbol(None)
                .end_symbol(None)
                .track_symbol(Some("│"))
                .thumb_symbol("█"),
            r.inner(Margin {
                vertical: 1,
                horizontal: 0,
            }),
            &mut ScrollbarState::new(max).position(app.detail_scroll),
        );
    }
}

/// Comando completo de exemplo, montado pelo próprio construtor de comandos (mesmas aspas e ordem).
pub fn example(o: &Opt, choice: Option<&Choice>) -> String {
    let mut v = Values::default();
    match (o.kind, choice) {
        (Kind::Choice, Some(c)) => {
            v.set(o.id, c.id);
            if let Some(h) = c.arg_from.and_then(catalog::get) {
                v.set(h.id, h.placeholder);
            }
        }
        (Kind::Bool, _) => v.set(o.id, "1"),
        _ => v.set(o.id, o.placeholder),
    }
    // opções que só funcionam junto com outra
    let need: &[(&str, &str)] = match o.id {
        "osl" | "osg" | "maxostries" => &[("O", "1")],
        "vint" | "vlight" | "vall" | "vtrace" | "allports" => &[("sV", "1")],
        "scriptargs" | "scriptargsfile" | "scripttrace" | "scripttimeout" => &[("sC", "1")],
        "S" => &[("e", "eth0"), ("Pn", "1")],
        "proxies" => &[("tec", "sT")],
        "exclude" | "excludefile" => &[("targets", "192.168.0.0/24")],
        "iL" | "iR" => &[("targets", "")],
        _ if o.standalone => &[("targets", "")],
        _ => &[],
    };
    for (id, val) in need {
        v.set(id, *val);
    }
    command::display(&command::build(&v))
}

fn admin(r: Root) -> &'static str {
    match r {
        Root::Hard => " Exige administrador.",
        Root::Soft => " Funciona melhor como administrador.",
        Root::None => "",
    }
}

/// Exemplo de uso da opção, montado com o valor de exemplo do catálogo.
fn usage(o: &Opt) -> String {
    let ph = o.placeholder;
    match (o.kind, o.fmt) {
        _ if o.flag.is_empty() => o.label.to_string(),
        (Kind::Bool, _) => o.flag.to_string(),
        (_, Fmt::Cat) => format!("{}{ph}", o.flag),
        (_, Fmt::Eq) => format!("{}={ph}", o.flag),
        _ => format!("{} {ph}", o.flag),
    }
}

/// "Exemplo: $ nmap ..." numa linha; se não couber, o comando vai embaixo, com recuo.
fn example_lines(t: &Theme, cmd: &str, indent: usize, w: usize, out: &mut Vec<Line<'static>>) {
    let pad = " ".repeat(indent);
    let cmd = format!("$ {cmd}");
    if indent + 9 + cmd.width() <= w {
        out.push(Line::from(vec![
            Span::raw(pad),
            Span::styled("Exemplo: ", t.dim()),
            Span::styled(cmd, t.ok()),
        ]));
        return;
    }
    out.push(Line::from(vec![
        Span::raw(pad.clone()),
        Span::styled("Exemplo:", t.dim()),
    ]));
    for l in wrap_spans(&[Span::styled(cmd, t.ok())], w.saturating_sub(indent + 2)) {
        let mut v = vec![Span::raw(format!("{pad}  "))];
        v.extend(l);
        out.push(Line::from(v));
    }
}

/// Uma opção na referência, no formato do manual: exemplo de uso numa linha e, embaixo e recuados,
/// o que faz, quando usar e o cuidado. Opções de escolha listam cada flag possível.
fn opt_lines(t: &Theme, o: &Opt, w: usize, out: &mut Vec<Line<'static>>) {
    let indented = |spans: Vec<Span<'static>>, out: &mut Vec<Line<'static>>| {
        for l in wrap_spans(&spans, w.saturating_sub(2)) {
            let mut v = vec![Span::raw("  ")];
            v.extend(l);
            out.push(Line::from(v));
        }
    };
    let choice = o.kind == Kind::Choice;
    if choice {
        out.push(Line::styled(o.label, t.bold()));
        indented(vec![Span::raw(o.what)], out);
    } else {
        out.push(Line::styled(usage(o), t.flag()));
        let mut v = vec![Span::raw(format!("{}{}", o.what, admin(o.root)))];
        if o.standalone {
            v.push(Span::styled(" Não faz scan.", t.dim()));
        }
        indented(v, out);
        example_lines(t, &example(o, None), 2, w, out);
    }
    if !o.when.is_empty() {
        indented(
            vec![Span::styled("Quando usar: ", t.dim()), Span::raw(o.when)],
            out,
        );
    }
    if !o.caution.is_empty() {
        indented(
            vec![Span::styled("Cuidado: ", t.warn()), Span::raw(o.caution)],
            out,
        );
    }
    for c in o.choices.iter().filter(|c| choice && !c.flag.is_empty()) {
        let key = match c.arg_from.and_then(catalog::get) {
            Some(h) => format!("{} {}", c.flag, h.placeholder),
            None => c.flag.to_string(),
        };
        out.push(Line::styled(format!("  {key}"), t.flag()));
        for l in wrap_spans(
            &[Span::raw(format!("{}{}", c.what, admin(c.root)))],
            w.saturating_sub(4),
        ) {
            let mut v = vec![Span::raw("    ")];
            v.extend(l);
            out.push(Line::from(v));
        }
        example_lines(t, &example(o, Some(c)), 4, w, out);
    }
    out.push(Line::raw(""));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nmap::analyze::{self, Level};

    /// Todo exemplo da referência é um comando válido: lido de volta dá o mesmo comando
    /// e não tem erro nem aviso de "só funciona junto com".
    #[test]
    fn exemplos_da_referencia_sao_comandos_validos() {
        let mut bad = Vec::new();
        for o in catalog::all().iter().filter(|o| !o.helper) {
            let cs: Vec<Option<&Choice>> = if o.kind == Kind::Choice {
                o.choices.iter().skip(1).map(Some).collect()
            } else {
                vec![None]
            };
            for c in cs {
                let ex = example(o, c);
                let v = command::parse(&ex).unwrap_or_else(|e| panic!("{ex}: {e}"));
                assert_eq!(command::display(&command::build(&v)), ex);
                for f in analyze::analyze(&v, true) {
                    if f.level == Level::Error || f.msg.contains("só funcion") {
                        bad.push(format!("{ex}: {}", f.msg));
                    }
                }
            }
        }
        assert!(bad.is_empty(), "{bad:#?}");
    }
}
