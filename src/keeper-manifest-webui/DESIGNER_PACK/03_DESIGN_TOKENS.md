
# Design Tokens

These tokens are the real contract in `keeper-manifest-webui/keeper_manifest_webui/static/styles.css`.
Light mode lives on `:root`. Dark mode overrides live under `[data-theme="dark"]`.
Design-safe restyling should prefer token edits over one-off hex values.

Brand notes:
- Primary accent is Keeper gold `#ffc700`.
- Sidebar chrome is charcoal `#1a1a2e`.
- The stylesheet header already says the UI is brand-adjacent and intentionally does **not** copy Keeper's trademarked lock mark.

Theming mechanism:
- JS toggles `data-theme` on `<html>`.
- Theme choice persists in localStorage key `keeper-manifest.webui.theme`.
- The CSS custom properties below are the single source of truth for both themes.

## Brand palette
| token | light value | dark value | usage |
| --- | --- | --- | --- |
| `--brand-gold` | `#ffc700` | `#ffc700` | Primary CTA, active state, focus-accent brand color. |
| `--brand-gold-hover` | `#ffb000` | `#ffb000` | Hover fill for primary actions. |
| `--brand-gold-press` | `#d99e00` | `#d99e00` | Pressed fill for primary actions. |
| `--brand-gold-soft` | `#fff3b0` | `#fff3b0` | Soft warning/highlight surface. |
| `--brand-charcoal` | `#1a1a2e` | `#1a1a2e` | Primary charcoal brand surface. |
| `--brand-charcoal-2` | `#232340` | `#232340` | Secondary charcoal depth. |
| `--brand-charcoal-3` | `#2d2d4a` | `#2d2d4a` | Tertiary charcoal depth. |
| `--brand-ink` | `#0f0f1c` | `#0f0f1c` | Darkest brand ink / code background base. |

## Light/Dark surfaces
| token | light value | dark value | usage |
| --- | --- | --- | --- |
| `--bg` | `#f6f7fa` | `#0e0e1a` | Page background. |
| `--bg-elev` | `#ffffff` | `#181828` | Elevated background behind main surfaces. |
| `--bg-sunken` | `#eeeff4` | `#0a0a14` | Inset / recessed surfaces. |
| `--surface` | `#ffffff` | `#181828` | Default card and control surface. |
| `--surface-2` | `#fafbfd` | `#20203a` | Secondary card/list hover surface. |
| `--border` | `#e3e5ec` | `#2a2a44` | Default borders. |
| `--border-strong` | `#c8ccd6` | `#3b3b5e` | Stronger separators and outlines. |
| `--shadow-card` | `0 1px 2px rgba(15, 15, 28, 0.05), 0 4px 16px rgba(15, 15, 28, 0.04)` | `0 1px 0 rgba(0, 0, 0, 0.4), 0 8px 24px rgba(0, 0, 0, 0.45)` | Card elevation shadow. |
| `--shadow-pop` | `0 12px 32px rgba(15, 15, 28, 0.18)` | `0 14px 36px rgba(0, 0, 0, 0.55)` | Toast / popup elevation shadow. |

## Text
| token | light value | dark value | usage |
| --- | --- | --- | --- |
| `--text` | `#1a1a2e` | `#ecedf3` | Primary body text. |
| `--text-muted` | `#5a5d72` | `#a3a6bf` | Secondary body text. |
| `--text-subtle` | `#888da3` | `#6f7390` | Quiet labels and helper text. |
| `--link` | `#1f3aa5` | `#ffd84a` | Hyperlinks and info accents. |

## Sidebar
| token | light value | dark value | usage |
| --- | --- | --- | --- |
| `--sidebar-bg` | `var(--brand-charcoal)` | `#0a0a14` | Sidebar background. |
| `--sidebar-text` | `#d7d9e6` | `#d7d9e6` | Sidebar nav text. |
| `--sidebar-text-muted` | `#888da3` | `#888da3` | Sidebar secondary text. |
| `--sidebar-active-bg` | `rgba(255, 199, 0, 0.16)` | `rgba(255, 199, 0, 0.20)` | Active nav row background. |
| `--sidebar-active-text` | `var(--brand-gold)` | `var(--brand-gold)` | Active nav text color. |
| `--sidebar-hover-bg` | `rgba(255, 255, 255, 0.05)` | `rgba(255, 255, 255, 0.05)` | Sidebar hover fill. |
| `--sidebar-active-bar` | `var(--brand-gold)` | `var(--brand-gold)` | Sidebar active accent. |

## Topbar
| token | light value | dark value | usage |
| --- | --- | --- | --- |
| `--topbar-bg` | `var(--bg-elev)` | `#181828` | Topbar background. |
| `--topbar-border` | `var(--border)` | `#2a2a44` | Topbar bottom border. |

## Status
| token | light value | dark value | usage |
| --- | --- | --- | --- |
| `--status-ok-bg` | `#e7f6ec` | `rgba(34, 178, 99, 0.18)` | Success pill / banner background. |
| `--status-ok-fg` | `#1c7a3a` | `#66daa1` | Success text/icon color. |
| `--status-warn-bg` | `#fff3b0` | `rgba(255, 199, 0, 0.18)` | Warning pill / banner background. |
| `--status-warn-fg` | `#846200` | `var(--brand-gold)` | Warning text/icon color. |
| `--status-err-bg` | `#fde0e0` | `rgba(232, 69, 69, 0.18)` | Error pill / banner background. |
| `--status-err-fg` | `#a61f1f` | `#ff8e8e` | Error text/icon color. |
| `--status-info-bg` | `#e3e9ff` | `rgba(149, 167, 255, 0.18)` | Info pill / banner background. |
| `--status-info-fg` | `#1f3aa5` | `#b9c5ff` | Info text/icon color. |

## Code
| token | light value | dark value | usage |
| --- | --- | --- | --- |
| `--code-bg` | `var(--brand-ink)` | `#050510` | Code blocks / terminal chrome background. |
| `--code-fg` | `#ecedf3` | `#d8d9e5` | Code text. |
| `--code-stderr-fg` | `#ff9090` | `#ff8e8e` | Error text inside code / terminal blocks. |

## Focus ring
| token | light value | dark value | usage |
| --- | --- | --- | --- |
| `--focus-ring` | `0 0 0 3px rgba(255, 199, 0, 0.55)` | `0 0 0 3px rgba(255, 199, 0, 0.55)` | Keyboard focus outline shadow. |

## Radius
| token | light value | dark value | usage |
| --- | --- | --- | --- |
| `--radius-sm` | `6px` | `6px` | Small controls and chips. |
| `--radius` | `10px` | `10px` | Default card and button radius. |
| `--radius-lg` | `14px` | `14px` | Large layout containers. |

## Spacing
| token | light value | dark value | usage |
| --- | --- | --- | --- |
| `--space-1` | `4px` | `4px` | Tightest spacing step. |
| `--space-2` | `8px` | `8px` | Small spacing step. |
| `--space-3` | `12px` | `12px` | Default compact gap. |
| `--space-4` | `16px` | `16px` | Default interior padding. |
| `--space-5` | `24px` | `24px` | Large section gap. |
| `--space-6` | `32px` | `32px` | Largest layout gap. |

## Layout dims
| token | light value | dark value | usage |
| --- | --- | --- | --- |
| `--sidebar-w` | `256px` | `256px` | Sidebar width. |
| `--topbar-h` | `72px` | `72px` | Topbar height. |

## Fonts
| token | light value | dark value | usage |
| --- | --- | --- | --- |
| `--font` | `"Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica,<br>    Arial, sans-serif` | `"Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica,<br>    Arial, sans-serif` | Primary UI typeface stack. |
| `--font-mono` | `"JetBrains Mono", ui-monospace, "SF Mono", Menlo, Consolas, monospace` | `"JetBrains Mono", ui-monospace, "SF Mono", Menlo, Consolas, monospace` | Monospace stack for code and paths. |
