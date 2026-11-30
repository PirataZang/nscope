//! Tela Ajuda: lista de tópicos à esquerda e o conteúdo do tópico escolhido à direita.

use super::{block, inner, kv_lines, wrap_spans};
use crate::app::{App, Hit};
use crate::i18n::{self, Help};
use crate::nmap::catalog::{self, Fmt, Kind, Opt, Root};
use crate::ui::theme::Theme;
use crate::util::truncate;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::Modifier;
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use unicode_width::UnicodeWidthStr;

pub fn draw(f: &mut Frame, app: &mut App, area: Rect) {
    let t = app.theme;
    let topics = i18n::help();
    let cur = app.cursor().min(topics.len() - 1);
    let left_w = topics.iter().map(|(n, _)| n.width()).max().unwrap_or(10) as u16 + 4;
    let [l, r] = Layout::horizontal([Constraint::Length(left_w), Constraint::Min(30)]).areas(area);

    f.render_widget(block(&t, "Tópicos"), l);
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
            let txt = truncate(&format!(" {name}"), li.width as usize);
            if n == cur {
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

    app.detail_scroll = app.detail_scroll.min(out.len().saturating_sub(1));
    let more = out.len() > ri.height as usize + app.detail_scroll;
    let title = match (app.detail_scroll > 0, more) {
        (_, true) => format!("{} (PgDn rola)", name.trim()),
        (true, false) => format!("{} (PgUp volta)", name.trim()),
        _ => name.trim().to_string(),
    };
    f.render_widget(block(&t, &title), r);
    f.render_widget(
        Paragraph::new(out).scroll((app.detail_scroll as u16, 0)),
        ri,
    );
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
    }
    out.push(Line::raw(""));
}
