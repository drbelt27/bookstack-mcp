---
name: BookStack MCP Admin
description: Calm, dense, table-first admin shell for a self-hosted MCP server.
colors:
  paper: "#f6f5f1"
  side: "#ecebe4"
  ink: "#1b1d1c"
  ink-muted: "#53585a"
  rule: "#d3d1c7"
  accent: "#0b6e5f"
  danger: "#b42318"
  warn: "#8a5a00"
  paper-dark: "#141716"
  side-dark: "#1b1f1e"
  ink-dark: "#e7e9e6"
  ink-muted-dark: "#a3aaa6"
  rule-dark: "#333a38"
  accent-dark: "#52c7b0"
  danger-dark: "#ff8a80"
  warn-dark: "#e8b04b"
typography:
  body:
    fontFamily: "system-ui, -apple-system, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif"
    fontSize: "0.9375rem"
    fontWeight: 400
    lineHeight: 1.5
  h1:
    fontSize: "1.375rem"
    fontWeight: 600
    lineHeight: 1.25
  h2:
    fontSize: "1rem"
    fontWeight: 600
  mono:
    fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"
    fontSize: "0.875em"
rounded:
  none: "0"
  sm: "2px"
spacing:
  row: "0.45rem"
  gutter: "2rem"
  gutter-narrow: "1rem"
components:
  button-primary:
    backgroundColor: "{colors.accent}"
    textColor: "#ffffff"
    rounded: "{rounded.sm}"
    padding: "0.45rem 1rem"
  nav-link-current:
    backgroundColor: "{colors.paper}"
    textColor: "{colors.accent}"
---

# Design System: BookStack MCP Admin

Source of truth: `crates/bsmcp-server/src/admin.css` (tokens on `:root`) and the shell in `crates/bsmcp-server/src/admin_ui.rs`. This file records the decisions; if they disagree, fix the CSS and then this file.

## Overview

**Creative North Star: "The Ledger"**

An operator opens this page to check a number or change a value, then leaves. The surface is a ledger: ruled rows, right-aligned tabular numerals, plain labels. It is read on a work monitor in a lit room, so the default is a warm off-white paper with ink text, and a dark twin follows the OS setting.

Key characteristics:
- One accent colour, spent on the current nav item, links, primary buttons, progress fill and focus ring.
- Structure comes from hairline rules and whitespace, not boxes. No cards, no shadows, no gradients, no icons, no emoji.
- Everything works without JavaScript and without a web font.

## Colors

One accent. Status colours (danger, warn) are functional and appear only as text next to a word that carries the meaning.

- **Paper** `#f6f5f1` / dark `#141716`: page background.
- **Side** `#ecebe4` / dark `#1b1f1e`: the navigation column only.
- **Ink** `#1b1d1c` / dark `#e7e9e6` and **Ink muted** `#53585a` / dark `#a3aaa6`: text and secondary text (both AA on paper and side).
- **Rule** `#d3d1c7` / dark `#333a38`: hairlines between rows and sections.
- **Accent** `#0b6e5f` / dark `#52c7b0`: the only brand colour. AA on paper in both themes.
- **Danger** `#b42318` / `#ff8a80`, **Warn** `#8a5a00` / `#e8b04b`: failure and caution text.

**The One Voice Rule.** Success is the accent, not a second green. Never add a second hue for decoration.

## Typography

System stack only (no downloads, no CDN). 15px body, `h1` 22px/600, `h2` 16px/600 introduced by a top rule. Numerals are `tabular-nums` in tables and right-aligned. Monospace is for code, JSON and identifiers only. Body measure is capped at 65ch.

## Layout

- Shell: 13rem fixed left navigation (sticky, full height) plus a content column capped at 62rem.
- Below 48rem the navigation becomes a wrapping strip above the content. No toggle, no script.
- Content is sections separated by `h2` + rule, then tables. Wide tables sit in `.scroll` (focusable, horizontal scroll) so the page never scrolls sideways at 375px.
- Skip link first in the tab order.

## Elevation & Depth

Flat. Hairline rules and the side/paper tonal step are the only depth cues. No shadows.

## Shapes

Square by default; 2px radius on inputs and buttons only. Progress is a 0.6rem square-ended bar.

## Components

- **Navigation:** text links; the current page has `aria-current="page"`, paper background, accent text, weight 600.
- **Table (`table`, `table.kv`):** header row in muted 13px; `th scope`; `.num` for right-aligned numerals; `.kv` for label/value pairs.
- **Status word (`.st .st-<state>`):** uppercase 13px word; colour reinforces, never replaces, the word.
- **Progress:** native `<progress>` with the done/total text beside it (no inline width).
- **Form:** label above or in the row header, 1px ink-muted border, primary button in accent, quiet outlined button for destructive-adjacent row actions (Cancel).
- **Focus:** 2px accent outline, 2px offset, on every interactive element.

## Do's and Don'ts

Do:
- Build every page with `admin_ui::page()` + `admin_ui::respond()`; add a row to `NAV` for a new page.
- Escape every dynamic value with `admin_ui::esc()`.
- Put new styles in `admin.css` using the tokens.
- Use a real `<form method="post">` for every action; keep the Origin check on POST handlers.

Don't:
- No inline `<script>`, `<style>`, `style=` or `on*=` (the CSP blocks them and tests fail).
- No cards, gradients, shadows, icons, emoji, hero sections, kicker labels, or metric tiles.
- No second accent colour; no colour-only status.
- No web fonts or CDN assets.
