---
trigger: model_decision
description: Visual, typographic, and UI anti-clutter standards when editing `site/`, `cosmic/`, or `docs/` visuals.
---

# Hack the Planet OS Visual Design Invariants

- **Clean Opening Composition**: On hero-led showcase views (`site/`), bleed the
  hero full-viewport to `y = 0` and keep initial top chrome minimal/unobtrusive so
  the monumental display title (`HACK THE PLANET OS`) and primary artwork land cleanly.
- **Typographic Discipline**: Use at most 2 intentional font families (primary UI
  sans + terminal monospace reserved strictly for authentic CLI/ASCII/log views).
  Maintain crisp contrast (`>= 4.5:1` WCAG AA) without relying on pure `#000000`
  or `#ffffff`.
- **Zero Decorative Chrome**: Do not stack unnecessary eyebrow kickers above section
  headings, decorative non-interactive pill walls over artwork, `01`/`02`/Roman
  numeral noise on cards/nav, nested card-in-card borders where whitespace suffices,
  or synthetic status dots/scroll cues.
- **Explicit Motion & Accessibility**: Always specify explicit CSS transition
  properties (never `transition: all`) and honor `@media (prefers-reduced-motion: reduce)`.
- **Zero External CDNs & 100% First-Party Purity**: Keep all fonts, scripts, icons,
  and imagery self-contained under `site/assets/` or `cosmic/`, with zero legacy
  third-party distro names anywhere.
