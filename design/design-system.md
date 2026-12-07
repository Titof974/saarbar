# saarbar dashboards: design system

This document describes the styles of the global dashboard (`global.html`) and of the branch dashboard (`repository.html`), the two pages it covers component by component, and of what every page shares.  [Other pages](#other-pages) lists what the rest add.  They are defined in:

- `internal/httpapi/web/static/app.css`
- `internal/httpapi/web/static/themes/light.css`
- `internal/httpapi/web/static/themes/dark.css`
- `internal/httpapi/web/static/themes/light-liquid.css`
- `internal/httpapi/web/static/themes/light-skill.css`
- `internal/httpapi/web/static/themes/dark-blue.css`
- `internal/httpapi/web/static/themes/dark-green.css`
- `internal/httpapi/web/static/themes/light-green.css`
- `internal/httpapi/web/static/themes/light-slate.css`
- `internal/httpapi/web/static/themes/dark-slate.css`
- `internal/httpapi/web/templates/layout.html`
- `internal/httpapi/web/templates/global.html`
- `internal/httpapi/web/templates/repository.html`
- `internal/httpapi/web/static/theme-init.js`
- `internal/httpapi/web/static/layout.js`
- `internal/httpapi/web/static/app.js`
- `internal/httpapi/web/static/global.js`
- `internal/httpapi/web/static/repository.js`

Every value is quoted as written in the CSS.

The sections up to [Components](#components) hold the settings common to all themes.  [Light theme](#light-theme), [Dark theme](#dark-theme), [Light-liquid theme](#light-liquid-theme), [Light-skill theme](#light-skill-theme), [Dark-blue theme](#dark-blue-theme), [Dark-green theme](#dark-green-theme) and [Light-green theme](#light-green-theme) hold the values specific to each: the colours, the material of the floating windows, the look of the buttons, and the page and header backgrounds.  `light-slate` and `dark-slate` declare the same tokens, and have no table here: their files are the record of their values.

## Theme

### Selection

Each theme is a file under `static/themes/`.  The file declares `color-scheme` and every token in one block, selected by the `data-theme` attribute of `<html>`:

- `themes/light.css`: `:root, :root[data-theme="light"]`
- `themes/dark.css`: `:root[data-theme="dark"]`
- `themes/light-liquid.css`: `:root[data-theme="light-liquid"]`
- `themes/light-skill.css`: `:root[data-theme="light-skill"]`
- `themes/dark-blue.css`: `:root[data-theme="dark-blue"]`
- `themes/dark-green.css`: `:root[data-theme="dark-green"]`
- `themes/light-green.css`: `:root[data-theme="light-green"]`
- `themes/light-slate.css`: `:root[data-theme="light-slate"]`
- `themes/dark-slate.css`: `:root[data-theme="dark-slate"]`

`layout.html` links every theme file, then `app.css`.  The rules of `app.css` refer to the tokens only.

A root without `data-theme` takes the light theme.

### Storage

The choice is stored in `localStorage` under the key `theme`, with the value `light`, `dark`, `light-slate`, `dark-slate`, `light-liquid`, `light-skill`, `dark-blue`, `dark-green` or `light-green`.

`theme-init.js`, the one script that blocks, in the `<head>` of every page, sets `data-theme` on `<html>` before the page paints: to the stored choice, else to `dark` or `light` from the browser preference (`prefers-color-scheme`).

Errors from `localStorage` are caught and ignored: the browser preference then selects the theme.

### Picker

The picker is `<select id="theme">` at the foot of the sidebar, with the options:

- `system`: removes the stored choice; the browser preference selects `light` or `dark`
- `light`
- `dark`
- `light-slate`
- `dark-slate`
- `light-liquid`
- `light-skill`
- `dark-blue`
- `dark-green`
- `light-green`

A change sets `data-theme` and stores the choice.

The script listens to changes of `(prefers-color-scheme: dark)`.  While no choice is stored, a change sets `data-theme` to the new preference.

### Other browser-side setting

The time zone `<select id="timezone">` stores its value in `localStorage` under the key `timezone`, beside the theme.  A change reloads the page.

## Colour tokens

Each token holds one value per theme.  The values are in [Light theme](#light-theme), [Dark theme](#dark-theme), [Light-liquid theme](#light-liquid-theme), [Light-skill theme](#light-skill-theme), [Dark-blue theme](#dark-blue-theme), [Dark-green theme](#dark-green-theme) and [Light-green theme](#light-green-theme).

Beyond the tokens the tables below list:

| Token | Used for |
|---|---|
| `--card-shadow` | the lift of a `.project-card`, none when a theme does not set it |
| `--clean-text` | the text of a check that found nothing |
| `--header-height` | the header's height, set by `layout.js` from the header, for what sticks below it |
| `--nav-on-bg`, `--nav-on-fg` | the current page in the sidebar |
| `--project-0` to `--project-7` | the eight colours of a project's swatch, picked by its slug |
| `--sidebar-bg` | the sidebar |
| `--subtle` | a faint wash of the text colour |
| `--swatch` | the colour a `.swatch` draws, set on it |
| `--about-marker` | the width of a `details.about`'s marker, set on it |
| `--mark`, `--z`, `--label-z`, `--line-z` | the graph page's colours and layers |

### Neutrals

| Token | Used by |
|---|---|
| `--bg` | `body` background; fill of the failed and running timeline dots, of `.dot.running` and `.progress::before`; hover of `.picker` items |
| `--fg` | `body` text; brand; `#timezone` and `#theme`; selected timeline label and its triangle; scroll arrows; tabs, `.trigger`, `#add`, menu items, `.more` on hover or open; dialogs; `.tag`; `.branch-filter select`; `#graph-tip` |
| `--muted` | `.muted`; header title and version; `.account-field` labels; `.grid th`; timeline labels; scale lines and numbers; `#graph-tip .state`; `.sev.ignored`, `.sev.none`; `.requested`; `.branch-filter label`; `#result .meta`; `.more`; dialog field labels; `.grid tr.suppressed` |
| `--line` | every `1px solid` border (header, warning lane, table cells, timeline, controls, dialogs, tooltip); dashed borders of `.sev.ignored`, `.requested`; the rule behind the timeline points; idle dot fill and ring; text of `.sev.zero`, `.sev.ignored.zero`, `#result .meta .sep`; spinner ring |
| `--card` | surfaces raised above the ground: `#timezone`, `.branch-filter select`, `#reload-notice`, row hover in `.grid`, scroll arrows, tabs, `.trigger`, `#add`, `.more`, `.menu-items`, dialogs, `#graph-tip` |

### Severities

| Token | Used by |
|---|---|
| `--critical` | `.sev.critical` background; `#graph .critical` stroke; `#graph-tip .critical` swatch; `#points button.critical::before` dot |
| `--high` | same selectors with `.high` |
| `--medium` | same selectors with `.medium` |
| `--low` | same selectors with `.low` |
| `--unknown` | same selectors with `.unknown` |
| `--clean` | `#points button.clean::before`: a succeeded check without findings |

### Accent, failure and warning

| Token | Used by |
|---|---|
| `--accent` | `.progress` text; ring and pulse fill of running dots; border and tint of the selected tab and picker item; top arc of the field spinner |
| `--link` | text of `a`, `#result .meta a.asked-by` included |
| `--link-hover` | text of `a` under the pointer; unset, `--link` mixed with 25% white |
| `--red-text` | text in red: `.failed`, `.grid td.failed` and its link; `#reload-notice` text and border; ring and cross of a failed timeline point; `.menu-items button.delete`; `button.remove`; `#confirm .actions button.danger` background and border; tint behind `#result .failed` |
| `--failure` | `.new` badge background (`NEW`, `LAPSED`); `.dot.failed` |
| `--warning-bg` | `.warning` background |
| `--warning-fg` | `.warning` text; dark in every theme, as the warning lane is pastel orange in every theme |

No template or script applies the class `failed` to a `.dot`: the rule `.dot.failed` has no element to style.

### Floating windows

The floating windows are the dialogs (`#confirm`, `#notice`, `#adder`, `#notifier`, `#sbom-uploader`, `#icon-setter`, `#provider-setter`, `#repository-setter`, `#finder`), the menus (`.menu-items`), the tooltips (`#graph-tip`, `#node-tip`, `#term-tip`) and the reload notice (`#reload-notice`).  Their material is a set of tokens:

| Token | Used by |
|---|---|
| `--float-bg` | background of every floating window |
| `--float-blur` | `backdrop-filter` of every floating window |
| `--float-shadow` | `box-shadow` of every floating window |
| `--float-border` | border colour of the dialogs, the menus and the tooltip; the reload notice keeps its `var(--red-text)` border |
| `--float-field-bg` | background of the inputs, the textareas and the action buttons of the dialogs |
| `--float-hover-bg` | background of a menu item under the pointer |
| `--float-hover-fg` | text colour of a menu item under the pointer; the Delete item keeps its red |
| `--placeholder` | placeholder text of every field, in the dialogs and on the pages (`::placeholder`) |
| `--radius-float` | radius of `#finder`; most themes also take it as `--box-radius`, which the other dialogs and the menus use |
| `--radius-tip` | radius of the tooltip |
| `--dialog-backdrop` | `::backdrop` of every dialog |

### Buttons

| Token | Used by |
|---|---|
| `--button-bg` | background of `.trigger`, `#add`, `.more`, `.tabs button` and `#timeline button.scroll` |
| `--button-border` | border colour of those buttons and of the dialog action buttons |
| `--button-border-width` | border width of the same buttons |
| `--button-shadow` | `box-shadow` of those buttons and of the dialog action buttons |
| `--button-blur` | `backdrop-filter` of those buttons and of the dialog action buttons |
| `--button-radius` | corner radius of the buttons; the reload notice stays a pill |
| `--button-hover-bg` | background of `.trigger`, `#add`, `.more`, `.tabs button` (except the selected tab) and `#timeline button.scroll` under the pointer |

### Page and header

| Token | Used by |
|---|---|
| `--page-image` | `background-image` of `body`, over `--bg`, fixed to the window |
| `--result-image` | `background-image` of `#result`, the area under the timeline on the branch dashboard, and of `#list`, the area under the bar on the global dashboard; each fills the window down to its bottom |
| `--header-bg` | background of `header`, of `nav.branches`, the lane of the branches on the branch dashboard, and of `.bar`, the lane of the global dashboard |
| `--box-bg` | background of `.wrap`, the box of the findings table and of the table of the branches |
| `--box-border` | border colour of `.wrap` |
| `--box-border-width` | border width of `.wrap` |
| `--box-radius` | corner radius of the boxes, the dialogs and the menus |
| `--maturity-high` | the HIGH maturity stamp (`.maturity.HIGH`) of the threats; unset, `--high`.  Dark and dark-blue, whose rows are dark, set it to `--high` mixed with 35% white |
| `--tip-bg` | background of the tooltips: the graphs' and the glossary terms'; unset, `--float-bg`.  The dark themes set it to `--bg` mixed with white: 18% in dark and dark-green, 7% in dark-blue |
| `--tile-hover-border` | border of a score card of the global dashboard under the pointer; unset, `--accent`.  Light sets it to `--bg` mixed with 25% black, dark-green to the green of `--box-border` at 70% |
| `--field-radius` | corner radius of the fields and the selects: half of `--box-radius`, at least 5px; set in `app.css`, not by a theme |
| `--box-hover-bg` | background of a row of `.wrap` under the pointer |
| `--timeline-bg` | background of `#timeline` |
| `--timeline-shadow` | `box-shadow` of `#timeline` |
| `--scrollbar-color` | `scrollbar-color` of `html`, inherited by every scroll bar: thumb then track, or `auto` |
| `--timeline-scrollbar-color` | `scrollbar-color` of `#points`, the scroll bar of the timeline, under the pointer; without it, the scroll bar is transparent and keeps its room |

### Checkboxes

| Token | Used by |
|---|---|
| `--checkbox-appearance` | `appearance` of every checkbox, which its label, a flex box, centres on the line of its text in every theme: `auto` leaves it to the browser, which ignores the tokens below; `none` draws it with them |
| `--checkbox-size` | width and height of a checkbox; `auto` keeps the browser's size |
| `--checkbox-border` | border colour of a checkbox, 1px, radius `3px` |
| `--checkbox-bg` | background of an unchecked checkbox |
| `--checkbox-checked-bg` | background of a checked checkbox |
| `--checkbox-check` | image of the check mark of a checked checkbox, centred, at the size of the box |

### Pressed state

| Token | Used by |
|---|---|
| `--pressed-scale` | `transform: scale()` of a button held down, for the same buttons as `--pressed-bg` |
| `--pressed-bg` | background of a button held down (`:active`): `.trigger`, `#add`, `.more`, `.tabs button`, `#timeline button.scroll`, the dialog action buttons, `#notice button`, the menu items.  `#confirm .actions button.danger`, `.menu-items button.delete` and disabled buttons keep their background |

### Colours outside the tokens

These values are the same in all themes.

| Value | Used by |
|---|---|
| `#fff` | text of `.sev`, `.new` and `#confirm .actions button.danger` |
| `transparent` | invisible borders of the selection triangle and of `.sev.ignored.zero` |
| `#D6FF4F`, `#0B0B0F`, `#C4B5FF`, `#FFB8E0` | lime, black, light violet and light pink of the sign-in drawing, set in its SVG |

### Mixed tints

| Tint | Expression | Used by |
|---|---|---|
| `--accent-tint` | a token: `color-mix(in srgb, var(--accent) N%, transparent)`, with N set by each theme | `.picker button.on`, and the selected pills where the theme gives them a fill |
| `--tab-on-bg` | a token: the background of the selected tab, `.tabs button.on` | |
| `--on-border` | a token: the border colour of the selected tab | |
| red tint 16% | `color-mix(in srgb, var(--red-text) 16%, transparent)` | `#result .failed` background |
| red tint 12% | `color-mix(in srgb, var(--red-text) 12%, transparent)` | hover of `.menu-items button.delete` and of `button.remove` in `#notify-list`, `#chat-list` |

## Severity and state

### Severity order

`app.js` declares the levels in this order, from worst to least:

1. `critical`
2. `high`
3. `medium`
4. `low`
5. `unknown`

The timeline dot of a succeeded check takes the first level with a count above zero, or `clean` when every count is zero.  Suppressed findings are not counted at their level.

### Severity badges (`.sev`)

| Class | Background | Text | Weight | Border |
|---|---|---|---|---|
| `.sev.critical` … `.sev.unknown` | the level's token | `#fff` | `600` | none |
| `.sev.zero` | `none` | `var(--line)` | `400` | none |
| `.sev.none` (`No vulnerability`) | `none` | `var(--muted)` | `400` | none |
| `.sev.ignored` | `none` | `var(--muted)` | `400` | `1px dashed var(--line)` |
| `.sev.ignored.zero` | `none` | `var(--line)` | `400` | `transparent` |
| `.sev.muted` | the level's token | `#fff` | `600` | none, with `opacity: .45` |

`.sev.muted` marks the level of a suppressed finding in the findings table.

### Check states

| State | Timeline point (`#points button`) | Global table |
|---|---|---|
| `queued`, `running` | class `running`: fill `var(--bg)`, ring `var(--accent)`, pulse animation | `.dot.running` before the branch name, same look; `.progress` cell `in progress` in `var(--accent)`, preceded by the same dot |
| `failed` | class `failed`: fill `var(--bg)`, ring and `content: "\2715"` cross in `var(--red-text)` | `td.failed` with the link `failed`, in `var(--red-text)`, truncated, the full message in the `title` |
| `succeeded` | class of the worst level, or `clean` | the counts (`.counts.fixed`) |
| never checked | none | `.muted` cells `never` and `never checked` |

The selected point carries the class `on` in addition to its state.

### Pulse

`@keyframes pulse { 50% { background-color: var(--accent); } }` runs on `#points button.running::before`, `.dot.running` and `.progress::before`, with `2s ease-in-out infinite`.  The 0% and 100% keyframes take the element's own fill, `var(--bg)`.

Only the fill changes: the size and the ring stay constant.

### Reduced motion

Under `@media (prefers-reduced-motion: reduce)`:

- the pulse is removed (`animation: none`)
- the field spinner slows from `.8s` to `animation-duration: 3s`

## Typography

### Font stacks

| Role | Stack |
|---|---|
| Body | `ui-sans-serif, -apple-system, "Segoe UI", system-ui, sans-serif` |
| Monospace (`--mono`) | `"Google Sans Code NF", ui-monospace, SFMono-Regular, Menlo, monospace` |

The body is set with `font: 14px/1.5`.  Controls set `font: inherit` to take the body font.

The monospace stack is declared once, as `--mono` on `:root` in `app.css`.  Google Sans Code NF is used where it is installed; elsewhere the browser takes the next font of the stack.

### Links

Links (`a`) are `var(--link)`, without underline, in every theme.  The colour alone sets them apart from the text.

A link under the pointer is `var(--link-hover)` where the theme sets it, else `--link` mixed with 25% white.  A severity badge that is a link (`a.sev`), as in the overview tile of the global dashboard, keeps its colours.

### Monospace uses

Every fixed-width text takes `--mono`.  These are set in it, on every page:

- branch names, also in the branch picker
- package names
- file names: the lockfiles and source paths
- URLs shown as text: the pull request a check was asked for
- configuration keys in the warning lane: the template function `codeSpans` sets each span the message writes between backticks as `code`
- revisions and dates (`time` elements)
- the version under the brand (`.sidebar a.brand small`)
- the failure message of a check (`#result .failed`)
- the git tags of a commit (`.tag`)
- `pre`, `code`, `kbd` and `samp`

The classes that carry it:

| Class or selector | Holds |
|---|---|
| `.num` | revisions, source paths, lockfiles; also `font-variant-numeric: tabular-nums` |
| `.mono` | branch and package names, wherever a template or a script writes them |
| `time` | dates; also `tabular-nums` |
| `#result .meta a.asked-by` | the pull request's URL |
| `code` | the configuration keys of the warnings; `pre`, `kbd` and `samp` take the font without the size |
| `.branch-picker select` | the branch picker of the branch dashboard |

`.num`, `.mono`, `time`, `code`, the pull request's URL and `#result .failed` are set at `font-size: var(--mono-size)`, `.97em`: at the same size, the lowercase letters of Google Sans Code NF are 3% taller than the body font's, so the fixed-width text matches the body text around it.  The branch picker keeps the size of the fields.

These stay in the body font: the repository names, the version numbers (`.version`, `tabular-nums` only, installed and fixed alike), the periods (`.period`, `tabular-nums` only), the date heading of `#result`, the timeline labels, the severity badges (`.sev`) and the advisory identifiers.  In `repository/branch`, only the branch is fixed-width.

### Sizes and weights

| Size | Weight | Other | Selectors |
|---|---|---|---|
| `14px` | inherited | line height `1.5` | `body` |
| `1.15rem` | `700` | `letter-spacing: -.01em` | `.sidebar a.brand` |
| `1.2rem` | `650` | `letter-spacing: -.01em` | `.page-title` |
| `1.05rem` | inherited | | `#result h2`, `#adder h2`, `#notifier h2` |
| `.95rem` | inherited | | `#notifier h3` |
| `.97em` (`--mono-size`) | inherited | | `.num`, `.mono`, `time`, `#result .failed` |
| `.88em` | inherited | | `#confirm p.muted` |
| `13px` | `800` | uppercase, `letter-spacing: 0.04em` | `#reload-notice` |
| `.82rem` | `600` | uppercase, `letter-spacing: .04em` | `.grid th` |
| `.82rem` | `600` | | `.sev` |
| `.82rem` | inherited | | `#timezone`, `#theme`, `.branch-filter label`, `.branch-filter select`, `.branch-picker`, `.trigger`, `#add`, `.more`, `.menu-items button`, dialog `.field` labels, `button.remove` |
| `.78rem` | inherited | | `#points button` labels, `#graph-tip`, `.tag` |
| `.72rem` | `700` | `letter-spacing: .04em` | `.new` |
| `.72rem` | inherited | | `.requested` |
| `.68rem` | `400` | monospace | `.sidebar a.brand small` |
| `.6rem` | `700` | | the cross in a failed timeline dot |
| `.6rem` | inherited | | `#timeline .scale text` |

The selected timeline label changes colour, not weight.

## Spacing

The horizontal gutter of the page is `1.25rem`.  It is set by `header`, `.warning`, `.branch-filter`, `.bar`, `nav.branches`, `#timeline`, `#result` and `#list`, and it is the padding of every dialog.

| Element | Padding | Gap |
|---|---|---|
| `.page > header` | `.85rem 1.25rem` | `.75rem` |
| `.warning` | `.5rem 1.25rem` | |
| `.bar` (two `.segmented` groups, `#add` and `#sbom-open`) | `.75rem 1.25rem`, background `var(--header-bg)`: the lane of the global dashboard | `.75rem` |
| `nav.branches` | `.75rem 1.25rem`, background `var(--header-bg)` | `.5rem .75rem` |
| `#timeline` | `1rem 1.25rem .4rem`: little room under its scroll bar | `.5rem` |
| `#result` | `.75rem 1.25rem 2.5rem`: the date stands as far below the timeline as the branch lane's controls stand above it, with more room under the box than above it | |
| `#list` | `1.25rem 1.25rem 2.5rem` | |
| `#result .meta` | margin `0 0 1rem` | `.5rem` |
| `.tabs` (centred) | margin `1.25rem 0 1.1rem` | `.4rem` |
| `.grid th`, `.grid td` | `.55rem .9rem`; `.55rem .6rem` in the boxes, `#list` and `.findings` | |
| `.counts` | | `.3rem` |
| dialogs | `1.25rem` | |
| dialog `.actions` | | `.5rem` |

## Borders, radii, shadows

### Borders

| Border | Selectors |
|---|---|
| `1px solid var(--line)` | separators under `header`, `.warning` and each table cell; outline of controls, pills, `.menu-items`, dialogs, `#graph-tip`, `.picker`, inputs |
| `1px dashed var(--line)` | `.sev.ignored`, `.requested` |
| `1px solid var(--red-text)` | `#reload-notice` |
| `2px solid var(--line)` | dots: `.dot`, `.progress::before`, `#points button::before`; the field spinner ring |

### Radii

| Radius | Selectors |
|---|---|
| `3px` | `.sev`, `.requested`, `.tag`, `.new`, `.picker` items |
| `4px` | `.picker`, `#adder .warning` |
| `var(--field-radius)` | `#timezone`, `#theme`, `.branch-filter select`, dialog inputs, the items of `.segmented`, which itself adds `3px` |
| `var(--box-radius)` | the boxes (`.wrap`), the dialogs but `#finder`, `.menu-items` |
| `var(--button-radius)` | `#reload-notice`, tabs, `.trigger`, `#add`, `.more`, dialog action buttons: `999px`, pills, but `6px` in `light-skill` and `8px` in `light-slate` and `dark-slate` |
| `50%` | dots, `#graph-tip .swatch`, the field spinner, the scroll buttons of the timeline |

### Shadows

The floating windows take `var(--float-shadow)`, buttons `var(--button-shadow)`, the timeline `var(--timeline-shadow)` and project cards `var(--card-shadow)`.  The switches of a `.segmented` group and the graph's cards have shadows of their own.

### Opacity

| Value | Use |
|---|---|
| `.35` | disabled controls: `#timeline button.scroll[disabled]`, `.trigger`, `.toggle`, `.delete`, dialog action buttons |
| `.45` | `.sev.muted` |
| `.7` | `.num` in a suppressed row |

Disabled controls also set `cursor: default`.

## Components

### Header and brand

`.page > header` is a sticky flex row, aligned on the centre, with a bottom border.  It holds `h1.page-title`, the page's title, alone.

The brand is in `.sidebar-top`: `a.brand`, linking to `/dashboard`, holds `img.brand-mark`, the word `sårbar`, and the version in `<small>`.  The sign-in page shows the word alone as `.signin-brand`, `data-testid="signin-brand"`: the icon is a detail of the drawing beside it.

`.brand-mark` is `appicon.svg` through an `img` with an empty `alt`, since the word beside it names the product: `28px` square, `border-radius: 8px`, `flex: none`.  It carries `data-testid="sidebar-brand-mark"`.

The foot of the sidebar, `.sidebar-foot`, holds `button#account-open`, `.account-open`, then **Collapse**.  The button is a line of the sidebar: `.account-mark`, a `22px` disc holding the reader's initial on `var(--nav-on-bg)` (`.initial`), or a figure on `var(--subtle)` for a token holder; `.account-name`, the login or "preferences", cut short; and a chevron turned up.  It is `var(--subtle)` on hover and while its menu is open, and its `title` holds the name and login whole.

`div#account-menu`, `.account-menu`, is a `popover` the button opens, so it lies over the page and closes on a click elsewhere or Escape.  The script places it `6px` above the button, as wide as the wide sidebar at least, inside the window: `position: fixed` on `--menu-left`, `--menu-bottom` and `--menu-width`.  It is a `var(--card)` box, `var(--line)` border, `var(--box-radius)`, padded `.75rem`, with a shadow, and holds `p#account`, `.account`, the name in bold over the login in `var(--muted)`; two `.account-field` labels, "time zone" and "theme", `.72rem` `var(--muted)`, over `select#timezone` and `select#theme`, full width, `var(--fg)` on `var(--card)`, padded `.3rem 1.2rem .3rem .45rem`, their border `var(--accent)` on hover; `a.account-link`, **connect an agent**, to `/api#connect`, under a `1px` rule, `.85rem` `var(--muted)`, `var(--fg)` on hover; and, for a person signed in, `form.account-out` under a `1px` rule, its **sign out** in `var(--muted)`, `var(--fg)` on hover.

Above 900 px every line of the sidebar, the finder's button, a page, the projects' heading excepted, and **Collapse**, and every line of the projects' panel, is `32px` tall with no padding above or below and no gap between, the size of a square of the narrowed sidebar.  A phone's menu keeps taller lines.

`button#sidebar-collapse`, `.sidebar-collapse`, is last in `.sidebar-foot`: the panel icon and the word "Collapse", in `var(--muted)`, turning `var(--fg)` on `var(--subtle)` on hover.  Above 900 px it narrows the sidebar to its icons, setting `data-sidebar="collapsed"` on the root, which the browser keeps in `localStorage` (`sidebar`) and `theme-init.js` sets again before the page paints.  The narrowed sidebar is one `32px` square wide (`--square`), padded `.5rem` across, plus the room of a scrollbar where the system shows one beside the content (`scrollbar-gutter: stable` on a width the squares set), and keeps, each control a `32px` square centred in it, stacked with no gap, the sidebar's parts `.75rem` apart and each heading's rule `.4rem` from what it parts:

- the brand's mark, without the word or the version;
- the finder's lens, without its word or keys;
- each page's icon and each project's `.swatch`, centred, naming what they open in a `title`;
- the projects' `.swatch` at the brand's size, `28px` with an `8px` radius and a `13px` letter, inside its square, since with no name beside it the mark is what tells a project apart;
- each heading as a `1px` rule of `var(--line)`, the first one dropped;
- the projects' heading as its rule, with `button#projects-toggle` under it, a folder in a square, on `var(--nav-on-bg)` while the panel is open or, closed, holds the project shown;
- the reader's `.account-open` as its disc alone in a square, naming the reader, or "Preferences", in its `title`, its menu opening over the page as when wide;
- **Collapse** at the foot, its icon turned, now "Expand the sidebar".

The login and the chevron of `.account-open` wait for the sidebar to widen.  Under 900 px the button is hidden and the menu is always whole, whatever was kept.

`#nav-projects` holds the control that opens the projects the reader sees.  Its `.nav-heading` is `button#projects-toggle`, `aria-expanded`, `aria-controls` naming where the list is: the word "projects", how many in `.projects-count`, pushed right, and a `12px` chevron pointing to the panel, turned back while it is open; it takes the heading's type and colour, turning `var(--fg)` on hover, while open, or while closed it holds the project shown.

Above 900 px the list is `aside#projects-panel`, `.projects-panel`, a column after `.sidebar` in `.shell`: `15rem` wide, sticky, the height of the window, `border-right: 1px solid var(--line)` and the sidebar's background, so it pushes `.page` over.  `.projects-panel-head` holds a `.nav-heading` with the count and `button#projects-close`, a `28px` square with a cross, as `.ask-new`.  `#projects-items` holds `#projects-scroll`, the projects and Unassigned as the sidebar's lines, scrolling on its own, then `a#projects-manage`, a pencil and "manage projects" in `var(--muted)`, under a `1px` rule, to the projects page.  Under 900 px the panel is not drawn: `#projects-items` moves into `#projects-list`, under the heading in the menu, and the chevron turns down while it is open.  The open state is kept in `localStorage` (`projects`).

### Icon

`static/appicon.svg` is the icon: the centre of the [sign-in drawing](#sign-in-drawing) on a tile of its violet, `#C4B5FF`, with corners of `228` in `1024`.  A lime disc, `#D6FF4F`, halved in `#0B0B0F` holds a pink core, `#FFB8E0`, halved in violet, both halves turned 35 degrees as in the drawing.  It takes nothing else from the drawing, so that it still reads at 16 pixels.  It is the favicon of every page and the sidebar's brand mark, scaled by the `img` or the browser, since an SVG has no fixed size.  It is embedded, and served with an entity tag.

### Bars

A bar the server sizes carries its size as data, since a page holds no `style` attribute: `data-width` holds a percentage, on a `.meter`'s fill, and `data-grow` a share, on a `.sevbar` segment.  `paintBars` in `layout.js` applies them through style properties, on every page, and `global.js` calls it again when a refresh replaces the rows.  A bar has no size until `layout.js` has run.

### Buttons

Buttons share `border: var(--button-border-width) solid var(--button-border)`, `border-radius: var(--button-radius)`, `box-shadow: var(--button-shadow)`, `backdrop-filter: var(--button-blur)`, `cursor: pointer` and `font: inherit`:

| Selector | Padding | Background | Text | Size |
|---|---|---|---|---|
| `.trigger` (`check now`) | `.25rem .7rem` | `var(--button-bg)` | `var(--fg)` | `.82rem` |
| `#add` (git-branch icon, `add branch`) | `.25rem .7rem` | `var(--button-bg)` | `var(--fg)` | `.82rem` |
| `.tabs button` (the notification media) | `.25rem .7rem` | `var(--button-bg)` | `var(--fg)` | inherited |
| `.more` (`…`) | `.25rem .55rem` | `var(--button-bg)` | `var(--muted)` | `.82rem` |
| dialog `.actions button`, `#notice button` | `.25rem .9rem` | `var(--float-field-bg)` | `var(--fg)` | inherited |

The selected tab (`.tabs button.on`) takes `var(--on-border)` as border and `var(--tab-on-bg)` as background.  Its text stays `var(--fg)`.

The icon of `#add` is Lucide's `git-branch` (Lucide 1.63.0), inline, `1.1em` square, stroked in `currentColor` at width `2`, with `.35rem` between it and the text.

`button.row-add` is the icon alone, on a project's `.project-head`, inside `.project-actions` between `.project-name` and `.project-totals`: a `28px` square with no border or background, as `button.fold`, text `var(--muted)`, and on hover `var(--subtle)` behind `var(--fg)`.  It holds the icon of `#add` or of `#sbom-open`, `16px` square, its focus outline is `2px solid var(--accent)` offset `2px`, and at `900px` or less it is `36px` square.  There the name takes the room left, so the buttons stay beside it however long the description runs, and the totals go under both.  `.project-actions` pushes itself right with `margin-left: auto`, so the totals after it give up theirs, and it is not drawn when neither button applies.

The danger button `#confirm .actions button.danger` (`Delete`) has background and border `var(--red-text)` and text `#fff`.  The stylesheet defines no other filled button.

The scroll buttons `#timeline button.scroll`, which hold Lucide's `chevron-left` and `chevron-right`, `1rem` square, are circles `1.44rem` across, background `var(--button-bg)`.

### Menu

`.menu` wraps `.more` and `.menu-items`.  `.menu-items` hangs below the right edge of the button (`right: 0; top: calc(100% + .25rem)`), with padding `.25rem`, radius `var(--box-radius)` and the material of the floating windows.

Menu items (`Enable`/`Disable`, `Notifications`, `Delete`) have no border, padding `.25rem .7rem`, size `.82rem`, left-aligned.  Their radius is `max(4px, calc(var(--box-radius) - 1px - .25rem))`: the menu's radius less its border and its padding, so that the highlight of an item follows the corner of the menu, and at least `4px`.  Hover sets background `var(--float-hover-bg)`.

`.menu-items button.delete` is `var(--red-text)`, with the 12% red tint on hover.

The script keeps one menu open at a time and closes it on a click outside `.menu` or on Escape.  `.more` carries `aria-expanded`; `.more[aria-expanded="true"]` takes `var(--fg)`.

### Selects and inputs

`#timezone`, `#theme`, `.branch-filter select` and `.branch-picker select` share:

- background `var(--card)`
- border `1px solid var(--line)`, radius `var(--field-radius)`
- size `.82rem`

The last two are padded `.25rem 1.2rem .25rem .4rem`, and the first two as [Header and brand](#header-and-brand) says.

The branch filter, labelled `filter`, submits its form on change.  It lists `all`, `added`, `requested`, `SBOMs`.

On the branch dashboard, `.branch-picker`, labelled `branch`, follows the branch filter in `nav.branches`.  Its `select#branch` lists the branches of the repository, the current one selected, and a branch a request created followed by `(requested)`.  Choosing a branch loads its dashboard.

Dialog inputs and textareas are block-level, full width, padding `.3rem .5rem`, background `var(--float-field-bg)`, border `1px solid var(--line)`, radius `var(--field-radius)`.  Textareas resize vertically only.

`.field.loading::after` draws a spinner at the right end of the field: `.75rem` square, `2px solid var(--line)` ring with a `var(--accent)` top arc, `spin .8s linear infinite`.

### Pickers

`.picker` is a bordered list (`max-height: 9rem`, `overflow-y: auto`, radius `4px`), hidden when empty.  Its items are full-width buttons or labels with padding `.2rem .4rem`, radius `3px`, hover background `var(--bg)`; the selected repository (`button.on`) takes the accent tint.

In `#notify-list` and `#chat-list`, each row holds its text and a `button.remove` (`Remove`) in `var(--red-text)`.

### Badges and counts

| Badge | Look | Content |
|---|---|---|
| `.sev` | see [Severity badges](#severity-badges-sev); `min-width: 1.9rem`, padding `.05rem .4rem`, radius `3px`, centred | a count or a level |
| `.requested` | dashed `var(--line)` border, `var(--muted)` text, `.72rem` | `req` on the global page |
| `.tag` | `1px solid var(--line)` border, no background, monospace `.78rem`, `var(--fg)`, `.9rem` of margin on its left in addition to the gap of `.meta`; an inline flex box with `.25rem` between Lucide's `tag` icon, `1.3em` square, and the name | a git tag of the revision |
| `.new` | `var(--failure)` background, `#fff`, `.72rem`, `700`, `.04em` | `NEW` or `LAPSED` |

`.counts.fixed` is a grid of `repeat(5, 2.1rem) max-content`: one column per level, then the suppressed tally.  A level at zero shows `.sev.zero` so the columns stay aligned across rows.  The suppressed tally has `margin-left: .3rem; margin-right: .6rem`.  `.counts.fixed.legend`, in the heading of the Result column, names the columns.

On the branch dashboard, `countsRow` builds `.counts` without `fixed`, with only the levels above zero, or `.sev.none` reading `No vulnerability`.  When findings are suppressed, it appends `label.sev.ignored.shows-ignored`: a checkbox and `<n> ignored`, which shows or hides the suppressed rows.  Its border is transparent.

### Grid table

`.grid` has collapsed borders, and takes the width its columns need: a box around one (`.wrap`) is `fit-content`, and `#list .grid` is full width.  Every cell has padding `.55rem .9rem`, left-aligned, and a bottom border `var(--line)`.

- `th`: `var(--muted)`, `.82rem`, `600`, uppercase, `.04em`
- `th svg`: a Lucide icon before a heading, `.8rem` square with a `.3rem` margin, the width of the dot and its margin, so that the heading of the branches stands in line with the names.  The icons are `git-branch` (Branch), `clock` (Period), `clock-arrow-left` (Last check), `clock-arrow-right` (Next check) and `shield-ban` (Result).  In the findings table, `app.js` draws `package` (Package), `message-square-warning` (Advisory) and `square-text` (Source)
- `tbody tr:hover`: background `var(--card)`
- `td.failed`: `var(--red-text)`, `max-width: 40ch`, one line with an ellipsis
- `td.action`, `th.action`: `width: 1%`, no left padding, no wrap; children separated by `.4rem`
- dates, the first column and the second body column do not wrap
- in the boxes, `#list` and `.findings`, every cell has padding `.55rem .6rem`; in `#list` no cell wraps
- `tr.suppressed`: `var(--muted)` text

In the global table, each branch name is preceded by a `.dot` (`.7rem`).  The dot is `visibility: hidden` except with `running`, so the names stay aligned.

The findings table and the global table are each wrapped in `.wrap`, a box with a `var(--box-border-width) solid var(--box-border)` border, the radius `var(--box-radius)` and the background `var(--box-bg)`; a row under the pointer takes `var(--box-hover-bg)`.  The line under each row is a 1px background of its cells in `var(--line)`, not a border, and stops 10px short of each side of the box; the last row has none.

The box of the findings table, `.wrap.findings`, scrolls with `overflow-x: auto`.  Above it `.findings-count` says how many findings are shown, with a `.trigger` that clears the filters while any is set.  The table, `.findings-table`, sorts from a `.sort` button in each heading, its order an arrow after it, and filters from a second heading row, `tr.column-filters`, in `var(--subtle)`: a field or a menu a column, `.8rem`, the field background and border of the dialogs.  The box of the global table does not scroll, so that the menu of a branch hangs out of it.

The table of the branches, `#list .grid`, uses `table-layout: fixed`: its third to seventh headings are `6rem`, `12rem`, `10rem`, `15rem` and `9.5rem` wide, and a cell that overflows ends in an ellipsis.  Under 700 px its head is hidden and each row is a card of its own, without the period and next-check cells.

The findings table sizes its columns by what they hold.  A hidden suppressed finding is a collapsed row (`visibility: collapse`), which keeps its part in the widths.  Cells break long words with `overflow-wrap: break-word`.  The Installed and Fixed in columns, headings included, are right-aligned.

### Timeline

`#timeline` is a flex row: a `.side` column (the button to older checks and the left scale), `ol#points`, a `.side` column (the button to newer checks and the right scale).  No line runs under it.  `#timeline-toggle`, in `nav.branches`, folds it, and the choice is kept in the browser.

`#points` always shows its horizontal scroll bar (`overflow-x: scroll`), so that the timeline keeps its height whether or not its checks overflow it.

`#points` scrolls horizontally, oldest check on the left.  A 1 px rule in `var(--line)` runs behind the points at `.72rem` from the top (`linear-gradient(var(--line), var(--line)) no-repeat 0 .72rem / 100% 1px`).

Each point is a `<button>` in a column: the dot (`::before`), the date label (`.78rem`, `var(--muted)`), and the selection triangle (`::after`).  A day is written once, under its last check, as `MM-DD`, or `MM-DD · n` when it had n checks; its other points have no label, and every point keeps its state and date in its `aria-label`.

The dot is `.95rem` square with `box-sizing: border-box`, a `2px` ring and radius `50%`.  Without a state class it takes `var(--line)` for fill and ring.  The classes applied by `app.js`:

| Class | Fill | Ring | Mark |
|---|---|---|---|
| `critical`, `high`, `medium`, `low`, `unknown` | the level's token | the level's token | |
| `clean` | `var(--clean)` | `var(--clean)` | |
| `failed` | `var(--bg)` | `var(--red-text)` | `✕` in `var(--red-text)` |
| `running` | `var(--bg)`, pulsing to `var(--accent)` | `var(--accent)` | |
| `on` | unchanged | unchanged | label in `var(--fg)`, triangle in `var(--fg)` |

The triangle is drawn on every point with transparent borders (`.42rem` each side, `.48rem` top).  `on` sets `border-top-color: var(--fg)`.

The `n` and `p` keys select the next and previous check.

### Graph and scales

`svg#graph` lies under the points, `10rem` high, absolutely positioned at the bottom of `#points`, which reserves `padding-bottom: 10.4rem`.  It draws one `path` per level, `stroke-width: 1.5`, round joins and caps, stroked in the level's token.  The worst level is drawn last.  Levels on the same count are drawn 1.5 px apart, the worst highest, so that each shows.  The graph is 96 px wider than its last point, and each line ends there on its count and level (`text.end`, `.68rem`, weight 650, in the level's token), the labels kept 11 px apart.  7 px are kept above the top and below none, so that a line at either and its label are not clipped.

Each `.side` column holds an `svg.scale`, `10rem` high: an axis and ticks in `var(--muted)`, `stroke-width: 1`, and numbers at `.6rem`, `tabular-nums`.  Its top is two to four equal steps of 1, 2 or 5 times a power of ten.

### Graph tooltip

`#graph-tip` is `position: fixed`, `pointer-events: none`, placed 6 px under the graph and centred on the check.  It has padding `.35rem .6rem`, border `1px solid var(--float-border)`, radius `var(--radius-tip)`, the material of the floating windows, size `.78rem`, no wrap.

Content:

- `.state`: `<status> — <date>`, in `var(--muted)`
- for a succeeded check that found something, `.total`, their number in bold, then one line per level: a `.swatch` (`.6rem` circle in the level's token) and `<count> <level>`
- for one that found nothing, `.none`, `no vulnerabilities` and a check mark in `var(--clean-text)`

It shows on hover of a point, and on hover of the graph within 12 px of a succeeded check.

### Result panel

`#result` holds the check date as `h2`, centred, then `.meta`: a flex row centred horizontally and vertically, `var(--muted)`, with `·` separators in `var(--line)`.  It carries, in this order, the revision (`.revision`: a `.num` link to the commit showing the first 7 characters of the revision, then `button.copy`, Lucide's `copy` icon, `1em` square, in `var(--muted)`, `var(--fg)` under the pointer, which copies the whole revision), the tags, the counts, the scanner version, the pull request link (`a.asked-by`), the `SBOM` and `SPDX` links, which download the check in those forms, and the `check now` button.

A failed check shows `#result .failed`: monospace at `var(--mono-size)`, `white-space: pre-wrap`, padding `.7rem .85rem`, radius `var(--box-radius)` as the box of the findings table, on the 16% red tint.

### Dialogs

All dialogs are `<dialog>` elements opened with `showModal()`:

| Dialog | Purpose | Width |
|---|---|---|
| `#notice` | a message with an `OK` button | `max-width: 32rem` |
| `#confirm` | confirmation of a branch deletion, with `Cancel` and `Delete` (`.danger`) | `max-width: 32rem` |
| `#adder` | adding branches: repository picker, branch picker, e-mail and Google Chat fields | `width: min(32rem, 92vw)` |
| `#notifier` | who a branch notifies: a tab per medium, each with its targets, a test and a way to add one | `width: min(40rem, 92vw)` |
| `#sbom-uploader` | uploading an SBOM: its project, subject, version and file | `width: min(32rem, 92vw)` |
| `#repository-setter` | adding a repository by hand, one step at a time: how it is reached, its public key, its branches | `width: min(36rem, 92vw)` |
| `#finder` | finding a page, project, branch, threat or package by name, opened from the sidebar or with ⌘K or Ctrl K | `width: min(40rem, calc(100vw - 2rem))` |

They share:

- border `1px solid var(--float-border)`, radius `var(--box-radius)`, padding `1.25rem`; `#finder` takes `var(--radius-float)` and no padding, its field and its list having their own
- the material of the floating windows, text `var(--fg)`
- backdrop `var(--dialog-backdrop)`
- `.actions`: a flex row aligned to the right, gap `.5rem`

Headings `h2` are `1.05rem` with margin `0 0 1rem`; `#notifier h3` is `.95rem`.  Errors are shown in a `p.failed`.

`#adder` and `#sbom-uploader` hold their form in `#adder-form` and `#sbom-form`, and a landed message beside it in `#adder-landed` and `#sbom-landed`, hidden until a dialog opened from a project's row is told that what it added is in another project.  The form then gives way to one paragraph, `role="status"`, margin `0 0 1rem` at `.85rem`, and a Close button in `.actions`, which takes the focus, and the heading says where it landed.

### Warning lane

`.warning` is a `div` with `role="alert"` under the header, rendered when the server reports a warning.  It spans the page width with padding `.5rem 1.25rem` and a bottom border `var(--line)`.  Its colours are `--warning-bg` and `--warning-fg`.

In `#adder`, the same warning is a `p.warning` with margin `0 0 1rem`, padding `.5rem .75rem`, no border and radius `4px`.

### Reload notice

`button#reload-notice` (`Reload the page`, title `The server runs another version of this page`) is hidden by default.

Placement:

- `position: fixed`, `top: 72px`, 8px under the line under the header, centred with `left: 50%; transform: translateX(-50%)`
- `z-index: 5`
- `max-width: calc(100vw - 32px)`

Look:

- pill with padding `8px 18px`, radius `999px`
- the material of the floating windows, border and text `var(--red-text)`
- `13px`, `800`, uppercase, `letter-spacing: 0.04em`

`layout.js` fetches `/v1/build` on load, on window focus, on `visibilitychange`, and every 5 s while the tab is visible.  The first answer records the build.  The button shows when a later answer reports another build, and a click reloads the page.

### Flow diagram

The graph page shows the flow when `flow`, the third button of the `.segmented` switch `#graph-view`, is pressed.  `[hidden]` hides `.graph-wrap`, whose own `display` would show it otherwise.  `.graph-bar.flow` hides the bar's fields and keeps the switch, which comes first in the bar so that it stays in its place in every view.

`svg#flow` is a `.wrap` box, as wide as the page but at least 640 px, which a phone scrolls across, at `font-size: .8rem`.  It holds three columns, ecosystems, packages and repositories, with one scale for all of them.

| Part | Style |
|---|---|
| node (`.flow-node`) | a 12 px wide bar in `var(--muted)` |
| band (`.flow-band.<severity>`) | a stripe per severity, the severity's token mixed with 30% white, `fill-opacity: .75` |
| label (`.flow-label`) | `var(--fg)`, ringed by a 3 px stroke in `var(--box-bg)` drawn under the text, so it stands over the bands; packages in `var(--mono)` at `var(--mono-size)`, shortened from the left to fit before the repositories |
| count (`.flow-count`) | after the label, `var(--muted)` |
| SBOM mark (`.flow-sbom`) | Lucide's `upload`, 12 px, stroked in `var(--muted)` |
| faded (`.faded`) | `opacity: .15`, on what the hovered band or node does not carry |

The tooltip is `#node-tip`, the relationship graph's.  A package and a repository take `cursor: pointer`.

### Sign-in drawing

The left panel of the sign-in page, `.signin-about`, shows an abstract drawing behind the brand and the pitch.  It is decoration: it holds no words or figures, it does not move, and `aria-hidden="true"` and `focusable="false"` keep it from assistive technology.

`svg.signin-art` is inline in `login.html`, the panel's first child, and carries `data-testid="signin-art"`.  It is placed absolutely to fill the panel, at `z-index: -1`, with `pointer-events: none`.  `.signin-about` is `position: relative` and sets `isolation: isolate`, so that the drawing lies over the panel's dotted ground and under its content.  `viewBox="0 0 1200 900"` with `preserveAspectRatio="xMaxYMid slice"` covers the panel and anchors the drawing to its right edge and its middle, so a wider panel shows more of it.

The drawing is the same in every theme.  Its four colours are presentation attributes in the SVG, which the Content-Security-Policy allows and which are listed under "Colours outside the tokens".  Its one thin rule is stroked in `currentColor`, so it takes the panel's colour and follows the theme.  The hazard band's pattern has the id `signin-hazard`, used once in the page.

The brand and the pitch stand on plates, so their text keeps the theme's contrast over anything behind it:

| Part | Style |
|---|---|
| `.signin-brand` | the word alone, with no mark; `background: var(--signin-plate, var(--bg))`, square corners, no border, padded `.5rem .75rem`, `align-self: flex-start` so the plate is as wide as the word |
| `.signin-pitch` | `background: var(--signin-plate, var(--bg))`, square corners, no border, padded `1.25rem`, within its `max-width: 34rem` |

`--signin-plate` is set by one theme only: `light-green`, whose text falls short of 4.5:1 on its `--bg`, sets `#236b78`.  Every other theme uses `--bg`.

At `800px` or less the drawing is not displayed, and the plates lose their ground and padding, so the brand and the pitch are plain text on the panel.

## Other pages

The pages this document does not take component by component build on the same tokens, and `app.css` holds what they add:

| Where | What it adds |
|---|---|
| every page | `.sidebar`, with `.sidebar-top`, `.sidebar-menu`, `.finder-open`, `nav.site`, `#nav-projects` and `.sidebar-foot`, with `.sidebar-collapse`; `.swatch`, under [A project's mark](#a-projects-mark) |
| both dashboards | `.sevbar`, `.segmented`, `.page-tabs`; on the global page `.overview` and its `.tile`s, and `.project-card`, which folds, with `.project-head`, holding `.project-actions`, and `.project-body`; where no branch is listed at all, `.empty-note.start`, the dashed `.empty-note` holding a line in `var(--fg)` and the first steps under it, centred and at most `40rem` wide; on a branch's page `.branch-band`, its `.band-findings` and `.band-facts` in one band over the tabs, and the findings `.by-package`, a `.package-row` each, its `.package-advisories` unfolding under it, with the `.grouping` switch beside the ecosystems |
| `threats.html`, `threat.html` | the filters and their `.pill`s, folded behind `.filters-open` on a phone, `.meter`, `.triage-form`, `.note-form`; the list `.threat-list`, a `.threat-row` each, its `.threat-detail` fetched and unfolded under it the first time it is opened; on a threat's page `.threat-facts` |
| `advisories.html`, `articles.html`, `research.html` | tables in a `.wrap.wide`, the width of the page, and on research `.funnel`; the article watch's matches in `table.article-matches`, two columns: `td.article-match`, `19rem`, holding the severity and the date, the repository and branch, the package and version, the fixed version and the file, a line each, then `td.article`, its title in bold over `.article-ids`, a bordered monospace chip per id, the summary at most `80ch`, and `.article-read`, small and muted; on a phone the match stands over its article |
| `sbom.html` | `nav.sbom-nav`; the band `.sbom-summary`, its `.sevbar` painted from `data-grow`; the tabs of the branch page; `.sbom-chart` holding `svg#sbom-chart`, a component to a `path.arc` filled by severity or in the clean colour lighter outwards (`.depth-N`), a group in the muted colour, and a `.centre` in the surface colour ringed by severity, beside `.sbom-detail` and under it on a phone; `table.sbom-components`, a row unfolding into `.sbom-facts`; `table.sbom-found`, `table.sbom-stated`; `.sbom-counts`, a headed table each |
| every page | `tables.js` gives each `table.grid` with one heading row a `.column-sort` button beside each heading (⇅, then the arrow of its order, `aria-sort` on the heading) and a `tr.column-filters` under them, in `var(--subtle)`, a field or a menu a column, shown from two rows; `.table-count` above the box says how many rows the filters show, with a `.table-clear`, drawn as a `.trigger` but no check's button, that clears them; a row they leave out takes `.filtered-out`.  `data-plain` keeps a table from them.  In the fixed columns of `#list` and `.threat-list` a field takes the width of its column |
| `inventory.html` | `.package-card`, and before a search `.spreads` with its `.spread-list` |
| `graph.html` | `.path-node`, and the views of `graph.js`, `paths.js` and `flow.js` |
| `ask.html` | `.ask-page` with `.ask-history`, headed by `.ask-history-heading` and the `+` of `button.ask-new`, and its `.ask-list`, `.ask-thread` of `.ask-turn`s, each an `.ask-q` and an `.ask-answer`, `.cite`, `.ask-card` beside the answer (a sheet on a phone), `.ask-evidence`, and the `.ask-composer` kept at the foot |
| `projects.html`, `access.html` | `section.project`, `section.group`, the rows of `tr.role`, each named in a `.role-name` whose tooltip says what it is for; on the projects page `#icon-setter`, under [A project's mark](#a-projects-mark) |
| `settings.html` | `table.manual-repositories`, a repository added by hand to a row, its address and keys wrapping anywhere, stacking into a block on a phone, and `#repository-setter`, whose steps (`#repository-access`, `#repository-key`, `#repository-branches`) show one at a time, its methods in `.provider-presets` tiles, its public key in a read-only `textarea` in the mono face and its branches in a `.picker` of checkboxes; `table.model-tasks`, a task to a row that stacks into a block on a phone, `.provider-cards` holding `.provider`, and `#provider-setter` with its `.provider-presets`; the article watch's `form.article-watch`, `table.article-sources`, a source to a row, its `.source-state` a dot (read, failing, paused), stacking into a block on a phone, and `form.add-source` |
| `glossary.html` | `.glossary-section`, `.glossary-term` |
| `api.html` | `.docs`, `.docs-index`, `.docs-section`, `.code` with its `.copy` button, `.token-form` (an `.inventory-search` on the text's margin), `.token-once` on the warning tokens, `.tokens` scrolling inside its `.wrap`, `.routes` holding `.route` and `.method`, `.tool` with `.tool-kind` and `.params`, `.skill` |
| `login.html` | `.signin-split`, `.signin-about`, `.signin-brand`, `.signin-pitch`, and `.signin-art`, under [Sign-in drawing](#sign-in-drawing) |

### A project's mark

`.swatch` is a project's mark: the first letter of its name, white, on `var(--swatch)`, the project's colour.  What is in no project is `.swatch.none`, a `?` in a dashed square.  One template, `projectMark` in `layout.html`, draws every mark the server renders, and `layout.js` draws the sidebar's the same way.

| Place | Size | Radius |
|---|---|---|
| sidebar, threats, a threat, one list on the repositories page | `18px` | `5px` |
| `.tile-project` on a branch's dashboard | `22px` | `6px` |
| `nav.branches`, the lane of a branch's dashboard | `24px` | `6px` |
| `.swatch.big`, the head of a card on the repositories and projects pages | `36px` | `9px` |

A project with an icon has an `img` in the tile, over the letter: absolute, covering the tile with `object-fit: cover`, so a picture that is not square is cropped to its centre, and rounded and clipped as the tile is.  `var(--swatch)` goes under it, so that the letter does not show through a picture with transparent parts.  The tile's colour shows until the image has loaded.  An image that fails is removed, by one listener in `layout.js`, which leaves the letter, and the page needs no `onerror`, which the Content-Security-Policy would refuse.  The image's `alt` is empty where the name sits beside the mark.  The one place it does not, one list, gives the tile a `title` and the image an `alt` of the name.

The card's colour stays the project's, picture or not.

`button.set-icon` is a `button.link` beside the description's on the projects page, `.5rem` from it, for those holding `access`.  It opens `#icon-setter`, one dialog for the page, built as `#sbom-uploader` is: `.icon-now` at its head, holding a copy of the tile and what the project holds now, the two fields, each with its hint in `p.muted`, a `p.failed` with `role="alert"`, and the actions, with `#icon-remove`, only when there is an icon, pushed to the left, apart from Cancel and Save.  While saving, Save reads "saving…" and the three buttons are disabled.

## Light theme

File: `static/themes/light.css`.  Selector: `:root, :root[data-theme="light"]`.  `color-scheme: light`.

### Neutrals

| Token | Value |
|---|---|
| `--bg` | `#f8f8f6` |
| `--fg` | `#1c1c1a` |
| `--muted` | `#6b6b66` |
| `--line` | `#e2e2dd` |
| `--card` | `#fff` |

### Severities

| Token | Value |
|---|---|
| `--critical` | `#dd24e0` |
| `--high` | `#ff2b3d` |
| `--medium` | `#ff8c1a` |
| `--low` | `#d97316` |
| `--unknown` | `#8f8f89` |
| `--clean` | `#a8dca8` |

### Accent, failure and warning

| Token | Value |
|---|---|
| `--accent` | `#286199` |
| `--link` | `#2f72b5`: the accent's hue, brighter |
| `--link-hover` | `#2b7fdc`: a saturated blue, for a link under the pointer |
| `--red-text` | `#d92534` |
| `--failure` | `#a3002c` |
| `--warning-bg` | `#ffe2c4` |
| `--warning-fg` | `#1c1c1a` |

### Mixed tints

`--accent-tint` is `color-mix(in srgb, var(--accent) 15%, transparent)`.

The selected ecosystem tab takes `var(--button-bg)`: the same as the other tabs.  Its border is `#b4b4ac`, darker than the `var(--line)` of the other tabs.

### Floating windows

| Token | Value |
|---|---|
| `--float-bg` | `var(--card)` |
| `--float-blur` | `none` |
| `--float-shadow` | `none` |
| `--float-border` | `var(--line)` |
| `--float-field-bg` | `var(--bg)` |
| `--float-hover-bg` | `var(--bg)` |
| `--float-hover-fg` | `var(--fg)` |
| `--placeholder` | `#959595` |
| `--radius-float` | `6px` |
| `--radius-tip` | `6px`: as the fields |
| `--dialog-backdrop` | `rgb(0 0 0 / .35)` |

### Pressed state

| Token | Value |
|---|---|
| `--pressed-bg` | `rgb(0 0 0 / .07)` |
| `--pressed-scale` | `1` |

### Buttons, page and header

| Token | Value |
|---|---|
| `--button-bg` | `var(--card)` |
| `--button-border` | `var(--line)` |
| `--button-border-width` | `1px` |
| `--button-shadow` | `none` |
| `--button-blur` | `none` |
| `--button-hover-bg` | `var(--card)` |
| `--button-radius` | `999px` |
| `--page-image` | `none` |
| `--result-image` | `none` |
| `--header-bg` | `transparent` |
| `--box-bg` | `#ffffff` |
| `--box-border` | `var(--line)` |
| `--box-border-width` | `1px` |
| `--box-radius` | `12px`: larger than `--radius-float` |
| `--box-hover-bg` | `#fafaf8`: a little darker than the box, which is white |
| `--timeline-bg` | `#ebebeb`: the page, a wee bit darker |
| `--timeline-shadow` | `inset 0 6px 8px -4px rgb(0 0 0 / .12), inset 0 -1px 0 rgb(255 255 255 / .8)`: the timeline is sunken into the page, with a shadow under its top edge and a white line along its bottom edge |
| `--scrollbar-color` | `auto` |
| `--timeline-scrollbar-color` | `#c4c4be transparent` |
| `--checkbox-appearance` | `auto` |
| `--checkbox-size` | `auto` |
| `--checkbox-border` | `transparent` |
| `--checkbox-bg` | `transparent` |
| `--checkbox-checked-bg` | `transparent` |
| `--checkbox-check` | `none` |

## Dark theme

File: `static/themes/dark.css`.  Selector: `:root[data-theme="dark"]`.  `color-scheme: dark`.

### Neutrals

| Token | Value |
|---|---|
| `--bg` | `#222222` |
| `--fg` | `#d8d8d8` |
| `--muted` | `#bcbcb6` |
| `--line` | `#5c5c63` |
| `--card` | `#333335` |

### Severities

| Token | Value |
|---|---|
| `--critical` | `#b833bd` |
| `--high` | `#d97676` |
| `--medium` | `#cc8c14` |
| `--low` | `#9e7014` |
| `--unknown` | `#8c8c86` |
| `--clean` | `#5f9e5f` |

### Accent, failure and warning

| Token | Value |
|---|---|
| `--accent` | `#6ea3da` |
| `--link` | `#90c8d6`: the colour of the comments of the Emacs theme damien-sombre, `#80b8c6`, a little lighter |
| `--red-text` | `#d97676` |
| `--failure` | `#e88080` |
| `--warning-bg` | `#f2c08e` |
| `--warning-fg` | `#1c1c1a` |

### Mixed tints

`--accent-tint` is `color-mix(in srgb, var(--accent) 22%, transparent)`.

The selected ecosystem tab takes `#383738`.  Its border is `#a0a0a0`.

### Floating windows

| Token | Value |
|---|---|
| `--float-bg` | `var(--card)` |
| `--float-blur` | `none` |
| `--float-shadow` | `none` |
| `--float-border` | `var(--line)` |
| `--float-field-bg` | `var(--bg)` |
| `--float-hover-bg` | `var(--bg)` |
| `--float-hover-fg` | `var(--fg)` |
| `--placeholder` | `#9a9a96` |
| `--radius-float` | `6px` |
| `--radius-tip` | `5px`: as the fields |
| `--dialog-backdrop` | `rgb(0 0 0 / .35)` |

### Pressed state

| Token | Value |
|---|---|
| `--pressed-bg` | `rgb(255 255 255 / .1)`: a pressed button is lighter on the dark ground |
| `--pressed-scale` | `1` |

### Buttons, page and header

| Token | Value |
|---|---|
| `--button-bg` | `#343434` |
| `--button-border` | `#4c4c4c` |
| `--button-border-width` | `1px` |
| `--button-shadow` | `none` |
| `--button-blur` | `none` |
| `--button-hover-bg` | `#3e3e3e` |
| `--button-radius` | `999px` |
| `--page-image` | `none` |
| `--result-image` | `none` |
| `--header-bg` | `transparent` |
| `--box-bg` | `#303030` |
| `--box-border` | `var(--line)` |
| `--box-border-width` | `1px` |
| `--box-radius` | `var(--radius-float)` |
| `--box-hover-bg` | `var(--card)` |
| `--timeline-bg` | `#141414`: darker than the page |
| `--timeline-shadow` | `inset 0 6px 8px -4px rgb(0 0 0 / .6), inset 0 -1px 0 rgb(255 255 255 / .05)`: the timeline is sunken into the page, with a shadow under its top edge and a faint light line along its bottom edge |
| `--scrollbar-color` | `auto` |
| `--timeline-scrollbar-color` | `#4c4c4c transparent`: the track is the background of the timeline |
| `--checkbox-appearance` | `none` |
| `--checkbox-size` | `13px` |
| `--checkbox-border` | `var(--line)` |
| `--checkbox-bg` | `#000000` |
| `--checkbox-checked-bg` | `#202020` |
| `--checkbox-check` | Lucide's `check`, stroked in `#e8e8e8` at width `3`, as an SVG data URL |

In the boxes (`.wrap`), the buttons are lighter: `--button-bg` is `#464646` and `--button-hover-bg` `#505050`.

## Light-liquid theme

File: `static/themes/light-liquid.css`.  Selector: `:root[data-theme="light-liquid"]`.  `color-scheme: light`.

Light-liquid is a light theme after Apple's Liquid Glass.  The colours follow the macOS system colours on a neutral almost-white grey ground.  The floating windows are slightly transparent: they blur and saturate the page behind them, and stand off it with a soft shadow, a light rim and larger radii.

### Neutrals

| Token | Value |
|---|---|
| `--bg` | `#fafafa` |
| `--fg` | `#1d1d1d` |
| `--muted` | `#6b6b6b` |
| `--line` | `#dedede` |
| `--card` | `#ffffff` |

### Severities

| Token | Value |
|---|---|
| `--critical` | `#a845d6` |
| `--high` | `#ff3b30` |
| `--medium` | `#ff9500` |
| `--low` | `#a2845e` |
| `--unknown` | `#8e8e8e` |
| `--clean` | `#9fdcae` |

### Accent, failure and warning

| Token | Value |
|---|---|
| `--accent` | `#0068d6` |
| `--link` | `var(--accent)` |
| `--red-text` | `#d70015` |
| `--failure` | `#b0001e` |
| `--warning-bg` | `#ffecc7` |
| `--warning-fg` | `#1d1d1d` |

### Mixed tints

`--accent-tint` is `color-mix(in srgb, var(--accent) 12%, transparent)`.

The selected ecosystem tab takes `var(--accent-tint)`.  Its border is `var(--accent)`.

### Floating windows

| Token | Value |
|---|---|
| `--float-bg` | `rgb(255 255 255 / .70)` |
| `--float-blur` | `blur(10px) saturate(180%)` |
| `--float-shadow` | `0 10px 30px rgb(0 0 0 / .10), 0 1px 3px rgb(0 0 0 / .06), inset 0 1px 0 rgb(255 255 255 / .9)` |
| `--float-border` | `rgb(255 255 255 / .6)` |
| `--float-field-bg` | `rgb(0 0 0 / .035)` |
| `--float-hover-bg` | `rgb(0 0 0 / .07)` |
| `--float-hover-fg` | `var(--fg)` |
| `--placeholder` | `#757575` |
| `--radius-float` | `18px` |
| `--radius-tip` | `10px` |
| `--dialog-backdrop` | `transparent`: the page behind a dialog is not dimmed |

The inset shadow draws the light rim along the top edge.

### Pressed state

| Token | Value |
|---|---|
| `--pressed-bg` | `rgb(0 0 0 / .07)`, as `--float-hover-bg` |
| `--pressed-scale` | `1` |

### Buttons, page and header

| Token | Value |
|---|---|
| `--button-bg` | `var(--card)` |
| `--button-border` | `var(--line)` |
| `--button-border-width` | `1px` |
| `--button-shadow` | `none` |
| `--button-blur` | `none` |
| `--button-hover-bg` | `var(--card)` |
| `--button-radius` | `999px` |
| `--page-image` | `none` |
| `--result-image` | `none` |
| `--header-bg` | `transparent` |
| `--box-bg` | `#fcfcfc` |
| `--box-border` | `var(--line)` |
| `--box-border-width` | `1px` |
| `--box-radius` | `var(--radius-float)` |
| `--box-hover-bg` | `#ffffff` |
| `--timeline-bg` | `transparent` |
| `--timeline-shadow` | `inset 0 6px 8px -4px rgb(0 0 0 / .12), inset 0 -1px 0 rgb(255 255 255 / .8)`: as in light, the timeline is sunken into the page |
| `--scrollbar-color` | `auto` |
| `--timeline-scrollbar-color` | `#c8c8c8 transparent` |
| `--checkbox-appearance` | `auto` |
| `--checkbox-size` | `auto` |
| `--checkbox-border` | `transparent` |
| `--checkbox-bg` | `transparent` |
| `--checkbox-checked-bg` | `transparent` |
| `--checkbox-check` | `none` |

### Contrast

On `--bg` and on `--card`, `--fg`, `--muted`, `--accent` and `--red-text` reach WCAG AA, 4.5:1 or more.  White on `--medium` is 2.2:1, as on the medium badge of the light theme.

## Light-skill theme

File: `static/themes/light-skill.css`.  Selector: `:root[data-theme="light-skill"]`.  `color-scheme: light`.

Light-skill is plain and light, its tokens in the manner of shadcn/ui:

- a near-white page, near-black text and light grey borders
- white cards with large rounded corners; the timeline is the page, darker
- terracotta, `#b85427`, as the one accent: links, selected pills, the menu item under the pointer, checked boxes
- white buttons with a light border and corners of `6px`, the site's, in place of pills

The site's fonts, Instrument Serif and Untitled Sans, and its black call-to-action buttons are not carried over: a theme sets neither fonts nor a primary button.

| Token | Value |
|---|---|
| `--bg` | `#fafafa` |
| `--fg` | `#0a0a0a` |
| `--muted` | `#737373` |
| `--line` | `#eaeaea` |
| `--card` | `#ffffff` |
| `--critical` | `#7c3aed` |
| `--high` | `#dc2626` |
| `--medium` | `#f59e0b` |
| `--low` | `#a16207` |
| `--unknown` | `#a3a3a3` |
| `--accent` | `#b85427` |
| `--link` | `var(--accent)` |
| `--accent-tint` | `color-mix(in srgb, var(--accent) 10%, transparent)` |
| `--tab-on-bg` | `var(--accent-tint)` |
| `--on-border` | `var(--accent)` |
| `--clean` | `#10b981` |
| `--red-text` | `#dc2626` |
| `--failure` | `#b91c1c` |
| `--warning-bg` | `#fbf1e4` |
| `--warning-fg` | `#0a0a0a` |
| `--float-bg` | `#ffffff` |
| `--float-blur` | `none` |
| `--float-shadow` | `0 8px 24px rgb(0 0 0 / .08), 0 1px 2px rgb(0 0 0 / .04)` |
| `--float-border` | `var(--line)` |
| `--float-field-bg` | `#fafafa` |
| `--placeholder` | `#8a8a8a` |
| `--float-hover-bg` | `var(--accent-tint)` |
| `--float-hover-fg` | `var(--fg)` |
| `--radius-float` | `12px` |
| `--radius-tip` | `8px` |
| `--dialog-backdrop` | `rgb(0 0 0 / .2)` |
| `--pressed-bg` | `rgb(0 0 0 / .06)` |
| `--pressed-scale` | `1` |
| `--button-bg` | `#ffffff` |
| `--button-border` | `var(--line)` |
| `--button-border-width` | `1px` |
| `--button-shadow` | `0 1px 2px rgb(0 0 0 / .05)` |
| `--button-blur` | `none` |
| `--button-hover-bg` | `#f4f4f5` |
| `--button-radius` | `6px` |
| `--page-image` | `none` |
| `--result-image` | `none` |
| `--header-bg` | `rgb(250 250 250 / .8)` |
| `--box-bg` | `#ffffff` |
| `--box-border` | `var(--line)` |
| `--box-border-width` | `1px` |
| `--box-radius` | `var(--radius-float)` |
| `--box-hover-bg` | `#faf8f4` |
| `--timeline-bg` | `#ededed`: the page, darker |
| `--timeline-shadow` | `inset 0 6px 8px -4px rgb(0 0 0 / .12), inset 0 -1px 0 rgb(255 255 255 / .8)`: as in light, the timeline is sunken into the page |
| `--scrollbar-color` | `auto` |
| `--timeline-scrollbar-color` | `#c2c2c2 transparent` |
| `--checkbox-appearance` | `none` |
| `--checkbox-size` | `13px` |
| `--checkbox-border` | `#c7c7c7` |
| `--checkbox-bg` | `#ffffff` |
| `--checkbox-checked-bg` | `var(--accent)` |
| `--checkbox-check` | Lucide's `check`, stroked in white at width `3`, as an SVG data URL |

On `--bg`, `--fg` is 19.0:1, `--muted` 4.5:1, `--accent` 4.6:1, `--red-text` 4.6:1.  White on `--medium` is 2.2:1, on `--unknown` 2.5:1.

## Dark-blue theme

File: `static/themes/dark-blue.css`.  Selector: `:root[data-theme="dark-blue"]`.  `color-scheme: dark`.

Dark-blue is a theme of teal and glass, its teals dark and leaning to blue:

- the page is teal, a little lighter at the top, and the header a bar of teal glass
- the buttons are glass capsules without a border, which shrink while pressed
- the menus are panels of teal glass, whose item under the pointer is blue

### Neutrals

| Token | Value |
|---|---|
| `--bg` | `#133f53` |
| `--fg` | `#e2e2e2`: a neutral light grey |
| `--muted` | `#dde3f0` |
| `--line` | `rgb(255 255 255 / .18)` |
| `--card` | `rgb(255 255 255 / .14)` |

### Severities

| Token | Value |
|---|---|
| `--critical` | `#be5cc2`: paler and lighter than the dark theme's |
| `--high` | `#e5484d` |
| `--medium` | `#eaaf00`: a lighter orange, towards yellow |
| `--low` | `#bc892f` |
| `--unknown` | `#8c8c86` |
| `--clean` | `#85d28e` |

### Accent, failure and warning

| Token | Value |
|---|---|
| `--accent` | `#c4dcff`: a blue, lightened for text on the teal |
| `--link` | `var(--accent)` |
| `--red-text` | `#ffb0a0`: a red, lightened for text on the teal |
| `--failure` | `#c0392b` |
| `--warning-bg` | `#f2c08e` |
| `--warning-fg` | `#1c1c1a` |

### Mixed tints

`--accent-tint` is `color-mix(in srgb, var(--accent) 22%, transparent)`.

The selected ecosystem tab takes `var(--accent-tint)`.  Its border is `var(--accent)`.

### Floating windows

| Token | Value |
|---|---|
| `--float-bg` | `color-mix(in srgb, #245d73 85%, transparent)` |
| `--float-blur` | `blur(20px) saturate(180%)` |
| `--float-shadow` | `inset 0 0 0 1px rgb(255 255 255 / .16), 0 4px 16px rgb(0 0 0 / .5)` |
| `--float-border` | `transparent`: the inset shadow draws the edge |
| `--float-field-bg` | `rgb(255 255 255 / .14)` |
| `--float-hover-bg` | `#4a8fe7` |
| `--float-hover-fg` | `var(--fg)` |
| `--placeholder` | `rgb(255 255 255 / .55)` |
| `--radius-float` | `10px` |
| `--radius-tip` | `7px` |
| `--dialog-backdrop` | `transparent` |

### Pressed state

| Token | Value |
|---|---|
| `--pressed-bg` | `rgb(255 255 255 / .22)`, as `--button-hover-bg` |
| `--pressed-scale` | `.97` |

### Buttons, page and header

| Token | Value |
|---|---|
| `--button-bg` | `rgb(255 255 255 / .14)` |
| `--button-border` | `transparent` |
| `--button-border-width` | `1px` |
| `--button-shadow` | `inset 0 1px 0 rgb(255 255 255 / .1), inset 0 0 0 1px rgb(255 255 255 / .14), 0 1px 1px rgb(0 0 0 / .15)`: kept flat |
| `--button-blur` | `blur(16px) saturate(120%)` |
| `--button-hover-bg` | `rgb(255 255 255 / .22)` |
| `--button-radius` | `999px` |
| `--page-image` | `linear-gradient(rgb(255 255 255 / .05), transparent)`: the page is `--bg` lightened by 5% of white at the top, fading to `--bg` at the bottom |
| `--result-image` | `none` |
| `--header-bg` | `color-mix(in srgb, #16556b 72%, transparent)` |
| `--box-bg` | `rgb(255 255 255 / .07)` |
| `--box-border` | `var(--line)` |
| `--box-border-width` | `1px` |
| `--box-radius` | `var(--radius-float)` |
| `--box-hover-bg` | `var(--card)` |
| `--timeline-bg` | `rgb(0 0 0 / .14)` |
| `--timeline-shadow` | `inset 0 6px 8px -4px rgb(0 0 0 / .45), inset 0 -1px 0 rgb(255 255 255 / .08)`: as in dark-green, the timeline is sunken into the page |
| `--scrollbar-color` | `#1f6684 #0d2c3a`: the thumb is `--bg` lightened, the track `--bg` darkened |
| `--timeline-scrollbar-color` | `#1f6684 transparent`: the track is the background of the timeline |
| `--checkbox-appearance` | `none` |
| `--checkbox-size` | `13px` |
| `--checkbox-border` | `rgb(255 255 255 / .3)` |
| `--checkbox-bg` | `#0d2c3a`, the track of the scroll bars |
| `--checkbox-checked-bg` | `var(--bg)` |
| `--checkbox-check` | Lucide's `check`, stroked in white at width `3`, as an SVG data URL |

### Contrast

The page runs from `#1f495c` at the top to `--bg`, `#133f53`, at the bottom.  On it, `--fg` is 8.5:1 to 9.9:1, `--muted` 7.5:1 to 8.8:1, `--accent` 6.9:1 to 8.1:1, `--red-text` 5.5:1 to 6.4:1.  White on `--medium` is 2.0:1.

## Dark-green theme

File: `static/themes/dark-green.css`.  Selector: `:root[data-theme="dark-green"]`.  `color-scheme: dark`.

Dark-green is a copy of [dark-blue](#dark-blue-theme): every token has the value it has in dark-blue, except:

| Token | Value |
|---|---|
| `--bg` | `#13545f`: a blue-teal |
| `--fg` | `#f0f0f0`: a neutral grey, almost white |
| `--critical` | `#c85bcc`: lighter than dark-blue's |
| `--tab-on-bg` | `color-mix(in srgb, var(--accent) 30%, transparent)`: lighter than the tint of the accent |
| `--timeline-shadow` | `inset 0 6px 8px -4px rgb(0 0 0 / .45), inset 0 -1px 0 rgb(255 255 255 / .14)`: the timeline is sunken into the page, with a shadow under its top edge and a light line along its bottom edge |
| `--high` | `#ec6a6e`: lighter than dark-blue's `#e5484d` |
| `--medium` | `#eda21a`: more orange than dark-blue's `#eaaf00` |
| `--low` | `#a87a2a`: darker than dark-blue's `#bc892f` |
| `--maturity-high` | unset, so `--high` |
| `--tip-bg` | `color-mix(in srgb, var(--bg) 82%, white)`: 18% of white, as dark's |
| `--float-bg` | `color-mix(in srgb, #185e69 85%, transparent)`: `--bg` a little lightened, in the tint of the page |
| `--on-border` | `#4a8792`: the colour of the upper left of the area under the timeline, `--bg` under the light of `--result-image` (`#2f6972`), lightened |
| `--page-image` | `none` |
| `--result-image` | `radial-gradient(farthest-corner at 0 0, rgb(255 255 255 / .12), transparent 65%), linear-gradient(to bottom right, transparent 30%, rgb(0 0 0 / .4))`: the area under the timeline is lit from its upper left, a light fading from that corner over a shade that darkens towards the lower right |
| `--box-bg` | `#f2f2f2`: light grey |
| `--box-hover-bg` | `#f9f9f9` |
| `--box-border` | `rgb(168 240 192 / .5)`: a light pastel green |
| `--box-border-width` | `1.5px` |
| `--scrollbar-color` | `#1e7482 #0b363e`: the thumb is `--bg` lightened, the track `--bg` darkened |
| `--timeline-scrollbar-color` | `#1e7482 transparent` |
| `--checkbox-bg` | `#0b363e`, the track of the scroll bars |

The boxes (`.wrap`) are light grey, so dark-green gives them their own text tokens:

| Token | Value |
|---|---|
| `--fg` | `#1c1c1a` |
| `--muted` | `#55554f` |
| `--line` | `rgb(0 0 0 / .14)` |
| `--accent` | `#1d5fb4` |
| `--link` | `var(--accent)` |
| `--red-text` | `#b42318` |
| `--placeholder` | `rgb(0 0 0 / .45)` |

A menu in a box (`.wrap .menu-items`) takes back the text of the page: `--fg` `#f0f0f0` and `--red-text` `#ffb0a0`.

So does a score card (`.overview .tile`), which is a box on the page's own colours: `--fg` `#f0f0f0`, `--muted` `#dde3f0`, `--line` `rgb(255 255 255 / .18)`, `--accent` `#c4dcff`, `--link` `var(--accent)` and `--red-text` `#ffb0a0`, with `--box-border` `rgb(168 240 192 / .3)` and `--tile-hover-border` `rgb(168 240 192 / .7)`.

## Light-green theme

File: `static/themes/light-green.css`.  Selector: `:root[data-theme="light-green"]`.  `color-scheme: dark`.

Light-green is a copy of [dark-green](#dark-green-theme): every token, and the tokens of the boxes and of their menus, have the value they have in dark-green, except `--tip-bg`, which it leaves unset, so that a tooltip takes `--float-bg`, the backgrounds in green and teal, 8% lighter (HSL lightness), and the page's gradient:

| Token | Value |
|---|---|
| `--bg` | `#2b7d8b` |
| `--float-bg` | `color-mix(in srgb, #207c8b 85%, transparent)` |
| `--header-bg` | `color-mix(in srgb, #1c6f8d 72%, transparent)` |
| `--timeline-bg` | `color-mix(in srgb, var(--bg) 86%, black)`: opaque, so the page's gradient does not show through it |
| `--page-image` | `linear-gradient(110deg, rgb(255 255 255 / .15), rgb(0 0 0 / .15) 60%)`: the page is `--bg` lightened by 15% of white at the upper left, darkened by 15% of black from 60% of the way to the lower right; the angle is near horizontal, so the shade changes mostly from left to right |

The header, the lane of the branches, the bar of the global dashboard and the area under the timeline show the page's gradient, fixed to the window, without `--header-bg` and with `--result-image: none`, so the gradient runs on from one to the other, under the opaque timeline.  It has no rule for the score cards, which keep the tokens of the boxes.

<!-- Local Variables: -->
<!-- eval: (rainbow-mode 1) -->
<!-- End: -->
