---
name: htp-nano-banana-design
description: >-
  Generate 4K multi-plane 2.5D parallax scenes, native RGBA cutouts, COSMIC OS
  wallpapers/icons, and WCAG-verified web visuals for Hack the Planet OS using
  Gemini Nano Banana 3 (`gemini-nano-banana-3`) and consistent --ref chaining.
---

# Hack the Planet OS — Nano Banana 3 Design Studio Workflow

Use this skill when generating visual assets, 2.5D scroll heroes, desktop themes,
or screenshots for `site/`, `cosmic/`, or `docs/`.

## 1. Hack the Planet OS Master Style Anchor

Lock every prompt to one consistent visual identity:

> "1995 Hackers/ANSI BBS nocturnal cinema aesthetic: deep obsidian-void darks
> (#080a0e), burnished metallic gold (#d4af37) key highlights, subtle phosphor
> CRT-green (#00ff66) tactical rim light, dark brushed anodized hardware texture,
> grounded directional ambient shadows, zero neon-purple clichés, zero pure
> #000000 or #ffffff extremes, zero white rim-light halos."

## 2. Five-Stage Nano Banana 3 Asset Pipeline

1. **Shot, Sightline & Open Copy Pocket Plan**: Before prompting, define:
   - `z-scene` (full-bleed 4K `--background opaque` environment with a calm,
     low-detail copy pocket tall enough for both desktop `1440x900` and `1366x768`).
   - `z-mid` & `z-near` (native RGBA subjects bled off 1-2 outer borders so cut
     seams stay invisible, leaving 70%+ empty alpha around the focal sightline).
2. **Base Scene Generation (`z-scene`)**: Prompt concisely (2-3 natural sentences)
   with `--background opaque` and save to a staging scratch directory outside the repo.
3. **Foreground Cutouts (`z-mid`, `z-near`)**: Chain with `--background transparent --ref <base_scene>`
   so lighting temperature, camera elevation, and shadow direction match the base plate.
4. **Alpha Hygiene & Optimization**:
   - Inspect alpha edges (`clean-rgba` / `inspect-alpha` checks) to strip matte
     fringes or detached specks.
   - Commit only final compressed PNG/WebP assets inside `site/assets/` and
     `cosmic/`; never commit temporary `work/` staging files or external CDN links.
5. **OS Icon & Wallpaper Variants**:
   - Export COSMIC desktop wallpapers (`3840x2160`), Greeter backdrops, and
     multi-size XDG app icons (Golden Pirate Owl w/ olive branch motif).

## 3. Multi-Viewport Visual & Contrast QA

Verify rendered pages across desktop (`1440x900`, `1366x768`) and mobile (`390x844`):
- Confirm all headlines and the last line of body/button copy meet WCAG AA (`>= 4.5:1`)
  contrast over imagery.
- Confirm transition seams show zero pre-wipe flashes and zero text/cutout overlap.
- Re-verify `tests/test_release_staging.py` (zero external CDN URLs) and
  `tests/test_manifests.py::test_first_party_brand_purity` after asset updates.
