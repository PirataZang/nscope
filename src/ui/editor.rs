//! Tela Editar: o comando inteiro num bloco editável em cima e, embaixo, a explicação de tudo.
//! O texto digitado é lido a cada tecla e vira as opções das outras abas (sem passar por shell).

use super::command::{finding_lines, pieces_lines, status_spans, summary_rows};
use super::{block, heading, inner, kv_lines, wrap_spans};
use crate::app::{App, Hit, KEY_ADDONS};
use crate::nmap::analyze::Finding;
use crate::nmap::command::Token;
use crate::nmap::noise;
use crate::nmap::profiles::ADDONS;
use crate::ui::theme::Theme;
use crate::ui::widgets::input::TextInput;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::Modifier;
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

/// Texto em edição quebrado em linhas de `width` colunas, com o cursor destacado.
fn input_lines(t: &Theme, input: &TextInput, width: usize) -> Vec<Line<'static>> {
    let width = width.max(4);
    let mut chars: Vec<char> = input.value().chars().collect();
    let cur = input.cursor().min(chars.len());
    if cur == chars.len() {
        chars.push(' ');
    }
    let mut lines = vec![vec![Span::styled("$ ", t.ok())]];
    let mut w = 2;
    for (n, c) in chars.into_iter().enumerate() {
        let cw = c.width().unwrap_or(0);
        if w + cw > width {
            lines.push(vec![Span::raw("  ")]);
            w = 2;
        }
        let st = if n == cur { t.selected() } else { t.normal() };
        lines
            .last_mut()
            .expect("sempre há uma linha")
            .push(Span::styled(c.to_string(), st));
        w += cw;
    }
    lines.into_iter().map(Line::from).collect()
}

pub fn draw(f: &mut Frame, app: &mut App, area: Rect, tokens: &[Token], findings: &[Finding]) {
    let t = app.theme;
    let w = area.width.saturating_sub(2) as usize;
    let editing = app.cmd_edit.is_some();

    // bloco de cima: o comando
    let mut top: Vec<Line> = match &app.cmd_edit {
        Some(e) => input_lines(&t, &e.input, w),
        None => wrap_spans(&super::command::command_spans(&t, tokens), w)
            .into_iter()
            .map(Line::from)
            .collect(),
    };
    top.truncate(6);
    top.push(Line::raw(""));
    let nz = noise::estimate(&app.values);
    top.push(Line::from(
        wrap_spans(
            &[
                Span::styled("Visibilidade ", t.dim()),
                Span::styled(noise::meter(nz.level), t.warn()),
                Span::styled(format!(" {} ", nz.label), t.bold()),
                Span::styled(
                    if nz.reasons.is_empty() {
                        String::new()
                    } else {
                        format!("· {}", nz.reasons.join(", "))
                    },
                    t.dim(),
                ),
            ],
            w,
        )
        .into_iter()
        .next()
        .unwrap_or_default(),
    ));
    top.push(match app.cmd_edit.as_ref().and_then(|e| e.error.as_ref()) {
        Some(err) => Line::from(
            wrap_spans(&[Span::styled(format!("✘ {err}"), t.err())], w)
                .into_iter()
                .next()
                .unwrap_or_default(),
        ),
        None if editing => Line::from(Span::styled(
            "✔ Comando entendido. Enter aplica · Esc desfaz tudo",
            t.ok(),
        )),
        None => Line::from(vec![
            Span::styled(" e ", t.tab_on()),
            Span::styled(
                " editar o texto: apague (Ctrl+U), digite ou cole outro",
                t.dim(),
            ),
        ]),
    });
    let top_h = (top.len() as u16 + 2).min(area.height / 2);
    let [cmd_box, bottom] =
        Layout::vertical([Constraint::Length(top_h), Constraint::Min(4)]).areas(area);
    let [add_box, explain] =
        Layout::horizontal([Constraint::Length(36), Constraint::Min(30)]).areas(bottom);
    draw_addons(f, app, add_box);
    let title = if editing {
        "Comando (editando)"
    } else {
        "Comando"
    };
    f.render_widget(
        block(&t, title).border_style(if editing { t.accent() } else { t.border() }),
        cmd_box,
    );
    f.render_widget(Paragraph::new(top), inner(cmd_box));
    if !editing {
        app.hits.push((inner(cmd_box), Hit::EditCmd));
    }

    // bloco de baixo: tudo o que o comando faz
    let ei = inner(explain);
    let ew = ei.width as usize;
    let mut lines: Vec<Line> = Vec::new();
    lines.push(heading(&t, "Cada parte do comando", false));
    lines.extend(pieces_lines(&t, tokens, ew));
    if !findings.is_empty() {
        lines.push(Line::raw(""));
        lines.push(heading(&t, &super::command::warnings_title(findings), true));
        for fd in findings {
            lines.extend(finding_lines(&t, fd, ew, false));
        }
    }
    lines.push(Line::raw(""));
    lines.push(heading(&t, "Resumo", false));
    let mut rows = summary_rows(app);
    rows.push((
        vec![Span::styled("Situação", t.dim())],
        status_spans(&t, findings),
    ));
    lines.extend(kv_lines(&rows, ew, 14));
    lines.push(Line::raw(""));
    lines.push(heading(&t, "Como esta aba funciona", false));
    let tips = [
        (
            "Recursos",
            "a lista à esquerda liga e desliga partes do comando (Enter). ▲ e ▼ mostram quanto cada uma soma ou tira da visibilidade.",
        ),
        (
            "Digite",
            "o comando como no terminal. O nmap e o sudo do começo são opcionais.",
        ),
        (
            "Opções",
            "as que o nscope conhece viram opções das outras abas (Configurar, Alvo) e ganham explicação.",
        ),
        (
            "Desconhecidas",
            "vão para Flags extras e seguem para o nmap como estão. Se tiverem valor, use --opcao=valor.",
        ),
        (
            "Sem shell",
            "; & | $ < > ( ) e o acento grave não são aceitos: nada aqui passa por um shell.",
        ),
    ];
    let rows: Vec<_> = tips
        .iter()
        .map(|(k, v)| {
            (
                vec![Span::styled(k.to_string(), t.flag())],
                vec![Span::styled(v.to_string(), t.dim())],
            )
        })
        .collect();
    lines.extend(kv_lines(&rows, ew, 14));

    app.detail_scroll = app.detail_scroll.min(lines.len().saturating_sub(1));
    let more = lines.len() > ei.height as usize + app.detail_scroll;
    let title = match (app.detail_scroll > 0, more) {
        (_, true) => "O que este comando faz (PgDn rola)",
        (true, false) => "O que este comando faz (PgUp volta)",
        _ => "O que este comando faz",
    };
    f.render_widget(block(&t, title), explain);
    f.render_widget(
        Paragraph::new(lines).scroll((app.detail_scroll as u16, 0)),
        ei,
    );
}

/// Lista de recursos (UDP, SO, velocidade...) com marca de ligado e efeito na visibilidade.
fn draw_addons(f: &mut Frame, app: &mut App, area: Rect) {
    let t = app.theme;
    f.render_widget(block(&t, "Adicionar ao comando"), area);
    let i = inner(area);
    let w = i.width as usize;
    let cur = app.cursor().min(ADDONS.len() - 1);
    let base = noise::estimate(&app.values).score;
    // (linha, índice do recurso) — cabeçalhos de grupo não têm índice
    let mut rows: Vec<(Line, Option<usize>)> = Vec::new();
    for (n, a) in ADDONS.iter().enumerate() {
        if n == 0 || ADDONS[n - 1].group != a.group {
            rows.push((
                Line::styled(a.group.to_uppercase(), t.dim().add_modifier(Modifier::BOLD)),
                None,
            ));
        }
        let on = a.on(&app.values);
        let d = noise::estimate(&a.toggle(&app.values)).score - base;
        let (dt, dst) = match d {
            0 => ("  ·".to_string(), t.dim()),
            d if d > 0 => (format!(" ▲{d}"), t.warn()),
            d => (format!(" ▼{}", -d), t.ok()),
        };
        let left = format!(
            "{} {} {}",
            if on { "[x]" } else { "[ ]" },
            a.label,
            a.flag()
        );
        let left = crate::util::truncate(&left, w.saturating_sub(dt.width()));
        let pad = w.saturating_sub(left.width() + dt.width());
        let st = if n == cur {
            t.selected()
        } else if on {
            t.ok()
        } else {
            t.normal()
        };
        rows.push((
            Line::from(vec![
                Span::styled(format!("{left}{}", " ".repeat(pad)), st),
                Span::styled(dt, if n == cur { t.selected() } else { dst }),
            ]),
            Some(n),
        ));
    }
    let sel = rows.iter().position(|(_, x)| *x == Some(cur)).unwrap_or(0);
    let h = i.height as usize;
    let mut off =
        super::widgets::list::scroll_offset(app.list_offset[KEY_ADDONS], sel, h, rows.len());
    if off == sel && off > 0 && rows[off - 1].1.is_none() {
        off -= 1; // mostra o grupo junto do primeiro item
    }
    app.list_offset[KEY_ADDONS] = off;
    let mut lines = Vec::new();
    for (y, (line, idx)) in rows.into_iter().skip(off).take(h).enumerate() {
        if let Some(n) = idx {
            app.hits.push((
                Rect {
                    y: i.y + y as u16,
                    height: 1,
                    ..i
                },
                Hit::Addon(n),
            ));
        }
        lines.push(line);
    }
    f.render_widget(Paragraph::new(lines), i);
}
