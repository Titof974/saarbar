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
- `internal/httpapi/web/static/themes/saarbar.css`
- `internal/httpapi/web/static/themes/light-slate.css`
- `internal/httpapi/web/static/themes/dark-slate.css`
- `internal/httpapi/web/templates/layout.html`
- `internal/httpapi/web/templates/global.html`
- `internal/httpapi/web/templates/repository.html`
- `internal/httpapi/web/static/theme-init.js`
- `internal/httpapi/web/static/ui.js`
- `internal/httpapi/web/static/layout.js`
- `internal/httpapi/web/static/app.js`
- `internal/httpapi/web/static/global.js`
- `internal/httpapi/web/static/repository.js`

Every value is quoted as written in the CSS.

The sections up to [Components](#components) hold the settings common to all themes.  [Light theme](#light-theme), [Dark theme](#dark-theme), [Light-liquid theme](#light-liquid-theme), [Light-skill theme](#light-skill-theme), [Dark-blue theme](#dark-blue-theme), [Dark-green theme](#dark-green-theme) and [Light-green theme](#light-green-theme) hold the values specific to each: the colours, the material of the floating windows, the look of the buttons, and the page and header backgrounds.  `light-slate`, `dark-slate` and `saarbar` declare the same tokens, and have no table here: their files are the record of their values.  `saarbar` is the app's icon as a page: its near-black for the ground, its lime for the accent, its violet for the links and the low level, and its pink for the critical level and a link under the pointer.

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
- `themes/saarbar.css`: `:root[data-theme="saarbar"]`

`layout.html` links every theme file, light first, then `app.css`, through its `stylesheets` template, which the sign-in page uses too.  The themes are listed once, as `themeNames` in `internal/httpapi/dashboard.go`: the links, the picker's options and a test that every file is listed come from it.  The rules of `app.css` refer to the tokens only.

A root without `data-theme` takes the light theme.

### Storage

The choice is stored in `localStorage` under the key `theme`, with the value `light`, `dark`, `light-slate`, `dark-slate`, `light-liquid`, `light-skill`, `dark-blue`, `dark-green`, `light-green` or `saarbar`.

`theme-init.js`, the one script that blocks, in the `<head>` of every page, sets `data-theme` on `<html>` before the page paints: to the stored choice, else to `dark` or `light` from the browser preference (`prefers-color-scheme`).

Errors from `localStorage` are caught and ignored: the browser preference then selects the theme.

### Picker

The picker is `<select id="theme">` in the reader's menu at the foot of the sidebar, with `system` then the themes of `themeNames`, in this order:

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
- `saarbar`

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
| `--fg` | `body` text; brand; `#timezone` and `#theme`; selected timeline label and its triangle; scroll arrows; every `.btn` but `.more`, which takes it on hover or open; menu items; dialogs; `.tag`; every field; `#graph-tip` |
| `--muted` | `.muted`; header title and version; `.account-field` labels; `.grid th`; timeline labels; scale lines, numbers and caption; `#graph-tip .state`; `.sev.ignored`, `.sev.none`; `.requested`; `.branch-filter label`; `#result .meta`; `.more`; dialog field labels; `.grid tr.suppressed` |
| `--line` | every `1px solid` border (header, warning lane, table cells, timeline, controls, dialogs, tooltip); dashed borders of `.sev.ignored`, `.requested`; the rule behind the timeline points; the dashed rules across the count graph; idle dot fill and ring; text of `.sev.zero`, `.sev.ignored.zero`, `#result .meta .sep`; spinner ring |
| `--card` | surfaces raised above the ground: every field of a page, through `--field-bg`; row hover in `.grid`; the buttons, through `--button-bg` where a theme sets it so; the chips of `.chip-nav`; the floating windows, through `--float-bg` where a theme sets it so; the sidebar, through `--sidebar-bg` |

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
| `--link-hover` | text of `a` under the pointer; unset, `--link` mixed with 25% white.  Light, light-slate and dark-slate set it.  Light sets it in its rule for itself alone, `:root:not([data-theme]), :root[data-theme="light"]`, since its main rule also holds a bare root, which every other theme would take |
| `--red-text` | text in red: `.failed`, `.grid td.failed` and its link; `#reload-notice` text and border; ring and cross of a failed timeline point; every `.destructive` button, link and menu item; `.btn.danger` background and border; tint behind `#result .failed` |
| `--medium-text`, `--high-text` | the medium and high levels as the colour of text, on the page and in the boxes: `.maturity.MEDIUM`, `.maturity.HIGH`, `.alert-state.ACKNOWLEDGED`.  The fills of the badges are mixed for the text on them, and read too thin as text; these are taken darker in the light themes and lighter in the dark ones, to 4.5:1 or more |
| `--failure` | `.new` badge background (`NEW`, `LAPSED`), with its text in `--on-failure` |
| `--warning-bg` | `.warning` background |
| `--warning-fg` | `.warning` text; dark in every theme, as the warning lane is pastel orange in every theme |

### Floating windows

The floating windows are the dialogs (every `dialog.modal`, and `#finder`), the menus (`.menu-items`, `.account-menu`), Ask's evidence card (`.ask-card`), the tooltips (`#graph-tip`, `#node-tip`, `#term-tip`) and the reload notice (`#reload-notice`).  Their material is a set of tokens:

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
| `--button-bg` | background of every `.btn`, of the file picker's button and of `#timeline button.scroll` |
| `--button-border` | border colour of those buttons and of the dialog action buttons |
| `--button-border-width` | border width of the same buttons |
| `--button-shadow` | `box-shadow` of those buttons and of the dialog action buttons |
| `--button-blur` | `backdrop-filter` of those buttons and of the dialog action buttons |
| `--button-radius` | corner radius of the buttons; the reload notice stays a pill |
| `--button-hover-bg` | background of the same buttons under the pointer; every theme sets it apart from `--button-bg`, so that a button shows the pointer |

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
| `--tip-bg` | background of the tooltips: the graphs' and the glossary terms'; unset, `--float-bg`.  The dark themes set it to `--bg` mixed with white: 18% in dark and dark-green, 7% in dark-blue |
| `--tile-hover-border` | border of a score card of the global dashboard under the pointer; unset, `--accent`.  Light sets it to `--bg` mixed with 25% black, dark-green to the green of `--box-border` at 70% |
| `--field-radius` | corner radius of the fields and the selects: half of `--box-radius`, at least 5px; set in `app.css`, not by a theme |
| `--box-hover-bg` | background of a row of `.wrap` under the pointer |
| `--timeline-bg` | background of `#timeline`; ring round the count graph's dots, which parts the dots of two levels at one count |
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
| `--pressed-bg` | background of a button held down (`:active`): every `.btn`, `#timeline button.scroll`, the menu items.  `.btn.danger`, the `.destructive` menu items and disabled buttons keep their background |

### Colours outside the tokens

These values are the same in all themes.

| Value | Used by |
|---|---|
| `#fff` | `--on-project`, set in `app.css`: the initial on each of the eight project colours |
| `--node-*`, set in `app.css` | the sixteen colours of the threat graph's types of node, pastel, read on every theme's box; a theme may set its own |
| `transparent` | invisible borders of the selection triangle and of `.sev.ignored.zero` |
| `#D6FF4F`, `#0B0B0F`, `#C4B5FF`, `#FFB8E0` | lime, black, light violet and light pink of the sign-in drawing, set in its SVG |

### Mixed tints

| Tint | Expression | Used by |
|---|---|---|
| `--accent-tint` | a token: `color-mix(in srgb, var(--accent) N%, transparent)`, with N set by each theme | `.picker button.on`, and the selected pills where the theme gives them a fill |
| `--tab-on-bg` | a token: the background of a selected pill, `.btn.on` and a checked `.pill` | |
| `--on-border` | a token: the border colour of the selected tab | |
| red tint 16% | `color-mix(in srgb, var(--red-text) 16%, transparent)` | `#result .failed` background |
| red tint 12% | `color-mix(in srgb, var(--red-text) 12%, transparent)` | hover of a `.destructive` button or menu item |

### Text on fills

Each theme sets the text that reads on a level's fill, on the red of a button that deletes and on the failure colour: white or `#1c1c1a`, whichever reaches the higher contrast on that fill in that theme.  Where neither reaches 4.5:1 the better is taken: on-low in dark (4.39), on-high in dark-blue (4.36), on-low in dark-green and light-green (4.46).

| Theme | `--on-critical` | `--on-high` | `--on-medium` | `--on-low` | `--on-unknown` | `--on-danger` | `--on-failure` | `--medium-text` | `--high-text` |
|---|---|---|---|---|---|---|---|---|---|
| light | `#fff` | `#fff` | `#1c1c1a` | `#fff` | `#1c1c1a` | `#fff` | `#fff` | `#ab5e11` | `#db2534` |
| dark | `#fff` | `#1c1c1a` | `#1c1c1a` | `#fff` | `#1c1c1a` | `#1c1c1a` | `#1c1c1a` | `#cd8e19` | `#dc8181` |
| light-slate | `#fff` | `#1c1c1a` | `#1c1c1a` | `#1c1c1a` | `#1c1c1a` | `#fff` | `#fff` | `#8f6c00` | `#c34b0a` |
| dark-slate | `#1c1c1a` | `#1c1c1a` | `#1c1c1a` | `#1c1c1a` | `#fff` | `#1c1c1a` | `#1c1c1a` | `#f2c94c` | `#f6894a` |
| light-liquid | `#fff` | `#1c1c1a` | `#1c1c1a` | `#1c1c1a` | `#1c1c1a` | `#fff` | `#fff` | `#a86200` | `#d93229` |
| light-skill | `#fff` | `#fff` | `#1c1c1a` | `#fff` | `#1c1c1a` | `#fff` | `#fff` | `#9f6707` | `#dc2626` |
| dark-blue | `#1c1c1a` | `#1c1c1a` | `#1c1c1a` | `#1c1c1a` | `#1c1c1a` | `#1c1c1a` | `#fff` | `#f0c545` | `#f5bbbd` |
| dark-green | `#1c1c1a` | `#1c1c1a` | `#1c1c1a` | `#1c1c1a` | `#1c1c1a` | `#1c1c1a` | `#fff` | `#f0b241`, `#936410` in the boxes | `#f4a9ab`, `#b15053` in the boxes |
| light-green | `#1c1c1a` | `#1c1c1a` | `#1c1c1a` | `#1c1c1a` | `#1c1c1a` | `#1c1c1a` | `#fff` | `#ffe4a8`, `#936410` in the boxes | `#ffdcdc`, `#b15053` in the boxes |
| saarbar | `#1c1c1a` | `#1c1c1a` | `#1c1c1a` | `#1c1c1a` | `#fff` | `#1c1c1a` | `#1c1c1a` | `#ffc24d` | `#ff7a6b` |

## Shared tokens

`app.css` sets, on `:root`, the values every theme shares, which a theme may still override:

| Token | Value | Used for |
|---|---|---|
| `--gutter` | `1.25rem` | the room between the page's edge and what stands on it: the horizontal padding of every lane, list and form, and of the dialogs |
| `--measure-page` | `64rem` | the widest a page of prose runs: `.docs`, `.glossary`, a threat's page, `details.about` |
| `--measure-text` | `46rem` | the widest a column of reading runs: `details.about p`, Ask's thread and its composer |
| `--text-2xs` … `--text-xl` | `.68rem`, `.75rem`, `.82rem`, `.85rem`, `.95rem`, `1rem`, `1.2rem` | the scale of type, see [Sizes and weights](#sizes-and-weights) |
| `--badge-radius` | `4px` | the corners of a badge, a picker's item and the column of counts |
| `--pill-radius` | `999px` | a mark that is a pill: `.kev`, `.status`, `.kind`, `.tool-kind`, `.member`, `.feed-chip`, `.pill-n`, `#reload-notice` |
| `--disabled-opacity` | `.4` | every disabled control, `:disabled` and `[aria-disabled="true"]` |
| `--icon-stroke` | `2` | the stroke of every icon, inline or drawn by `.glyph` |
| `--raise-shadow` | `0 1px 2px rgb(0 0 0 / .1)` | the lift of the pressed `.segmented` item and of a path card |
| `--field-bg` | `var(--card)`; `var(--float-field-bg)` in `.modal` and `#finder` | the ground of every field |
| `--z-raised`, `--z-sticky`, `--z-panel`, `--z-overlay`, `--z-popover`, `--z-tooltip` | `1`, `4`, `5`, `15`, `20`, `30` | the layers: over its siblings in its own box, the sticky header and lanes, the sidebar and the projects' panel, Ask's history on a phone, the menus, the reload notice and Ask's card, the tooltips |
| `--on-project` | `#fff` | the initial on a project's colour |
| `--node-*`, `--node-other` | see [Colours outside the tokens](#colours-outside-the-tokens) | a type of node of the threat graph |

The breakpoints, which a media query cannot take from a token, are four, named in a comment at the head of `app.css`: `600px` a phone, `700px` where tables become cards, `900px` where the sidebar becomes a bar at the top, `1100px` where wide tables give up a column.  `1400px` is the one wider step, where Ask has room for its evidence beside the answer.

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
| `.sev.critical` … `.sev.unknown` | `var(--level)` | `var(--on-level)` | `600` | none |
| `.sev.zero` | `none` | `var(--line)` | `400` | none |
| `.sev.none` (`No vulnerability`) | `none` | `var(--muted)` | `400` | none |
| `.sev.ignored` | `none` | `var(--muted)` | `400` | `1px dashed var(--line)` |
| `.sev.ignored.zero` | `none` | `var(--line)` | `400` | `transparent` |
| `.sev.muted` | `var(--level)` | `var(--on-level)` | `600` | none, with `opacity: .45` |

`.sev.muted` marks the level of a suppressed finding in the findings table.

Each level's class, `.critical` to `.unknown`, sets `--level` to its colour and `--on-level` to the text that reads on it, wherever it stands; `.clean` sets `--level` to `--clean`.  Every badge, bar segment, graph line, dot and label, tooltip swatch, timeline dot, SBOM arc and ring, flow band and path card reads them, so that a theme's colours reach all of them from one rule per level.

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

- every transition takes no time, by one rule at the head of `app.css`
- the pulse is removed (`animation: none`)
- the field spinner slows from `.8s` to `animation-duration: 3s`
- the threat graph settles its layout before drawing it, and shows it once at rest; a node dragged still follows the pointer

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

The sizes are a scale of seven tokens, set on `:root` in `app.css`; the body, `14px`, falls between `--text-md` and `--text-base`.  A rule takes the step its text plays, never a size of its own.

| Token | Size | Holds |
|---|---|---|
| `--text-2xs` | `.68rem` | the eyebrows (`.eyebrow`: the sidebar's groups, the finder's kinds, the conversations, the parts of a project's card), the version under the brand, the timeline's scale, the graph's end labels, a path card's count |
| `--text-xs` | `.75rem` | the badges, the timeline's labels, `#graph-tip`, the tooltips, small notes |
| `--text-sm` | `.82rem` | every button and field, the labels of the forms, the table headings, `.sev`, the menu items, `#reload-notice` |
| `--text-md` | `.85rem` | secondary text: the sidebar's lines, the project's description, a threat's detail, the band's facts |
| `--text-base` | `.95rem` | a part's title (`.sub-title`), the dialogs' `h3`, Ask's answer |
| `--text-lg` | `1rem` | a section's title (`.list-title`), a project's and a package's name, the dialogs' `h2`, the date heading of `#result` |
| `--text-xl` | `1.2rem` | the page's title (`.page-title`, `nav.branches .repo-name`), the brand |

Beyond the scale stand the figures meant to be read at a glance, each once: the score cards' `1.7rem`, the band's total `1.35rem`, a threat's name `1.75rem`, the sign-in title `1.8rem` and pitch; and the letters of the marks, in pixels as their tiles are.  `--mono-size`, `.97em`, sets the fixed-width text beside the body text.

| Weight | Holds |
|---|---|
| `700` | the brand, the figures, the letters of the marks |
| `650` | the page's title, a project's and a package's name, a threat's name |
| `600` | the badges, the table headings, the eyebrows, the section titles, a selected tab or page |
| inherited | everything else |

The selected timeline label changes colour, not weight.

## Spacing

The horizontal gutter of the page is `--gutter`, `1.25rem`.  It is set by `header`, `.warning`, `.branch-filter`, `.bar`, `nav.branches`, `#timeline`, `#result` and `#list`, and it is the padding of every dialog.

| Element | Padding | Gap |
|---|---|---|
| `.page > header` | `.85rem 1.25rem` | `.75rem` |
| `.warning` | `.5rem 1.25rem` | |
| `.bar` (two `.segmented` groups, `#add`, `#image-open` and `#sbom-open`) | `.75rem 1.25rem`, background `var(--header-bg)`: the lane of the global dashboard | `.75rem` |
| `nav.branches` | `.75rem 1.25rem`, background `var(--header-bg)` | `.5rem .75rem` |
| `#timeline` | `1rem 1.25rem .4rem`: little room under its scroll bar | `.5rem` |
| `#result` | `.75rem 1.25rem 2.5rem`: the date stands as far below the timeline as the branch lane's controls stand above it, with more room under the box than above it | |
| `#list` | `1.25rem 1.25rem 2.5rem` | |
| `#result .meta` | margin `0 0 1rem` | `.5rem` |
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
| `--badge-radius`, `4px` | `.sev` and every badge but the pills, `.picker` items, `kbd`, `.cite` |
| `--pill-radius`, `999px` | the marks that are pills: `.kev`, `.status`, `.kind`, `.tool-kind`, `.member`, `.feed-chip`, `.pill-n`; `#reload-notice` |
| `var(--field-radius)` | every field, `.picker`, `.icon-btn`, the items of `.segmented`, which itself adds `3px`; `.warning.inline`; a tag watch's `.tag-rule` |
| `var(--box-radius)` | the boxes (`.wrap`), `.modal` dialogs, `.menu-items`, `.account-menu`, `.ask-card` |
| `var(--radius-float)` | `#finder` |
| `var(--button-radius)` | every `.btn`, the filters' `.pill`s, the chips of `.chip-nav`: `999px`, pills, but `6px` in `light-skill` and `8px` in `light-slate` and `dark-slate`, where a control is a rounded square |
| `50%` | dots, `#graph-tip .swatch`, the field spinner, the scroll buttons of the timeline |

A control takes the theme's `--button-radius`; a mark that is a pill stays a pill in every theme, since it is no control.  The marks of the projects keep the radii of their sizes, in [A project's mark](#a-projects-mark).

### Shadows

The floating windows take `var(--float-shadow)`, buttons `var(--button-shadow)`, the timeline `var(--timeline-shadow)` and project cards `var(--card-shadow)`.  The switches of a `.segmented` group and the graph's cards have shadows of their own.

### Opacity

| Value | Use |
|---|---|
| `--disabled-opacity`, `.4` | every disabled control, `:disabled` and `[aria-disabled="true"]`, by one rule at the head of `app.css`, with `cursor: default` |
| `.45` | `.sev.muted` |
| `.55` | `.vex.unauthoritative` |
| `.7` | `.num` in a suppressed row |

### Focus

Every control shows the focus the same way, by one rule at the head of `app.css`: `:focus-visible` draws a `2px solid var(--accent)` outline, `2px` off the control.  A click with the mouse draws none.  A menu item under the focus takes the fill it takes under the pointer instead, and a ring of the SBOM chart its stroke.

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

A button is `.btn`, whatever it does, on every page and in every dialog; the file picker's button, `::file-selector-button`, takes the same declarations.  It shares `border: var(--button-border-width) solid var(--button-border)`, `border-radius: var(--button-radius)`, `box-shadow: var(--button-shadow)`, `backdrop-filter: var(--button-blur)`, padding `.25rem .7rem`, size `--text-sm` and line height `1.5`, so that it is as tall as a field beside it.  Under the pointer it takes `--button-hover-bg`, held down `--pressed-bg` and `--pressed-scale`.

| Class | Look | Used for |
|---|---|---|
| `.btn` | `var(--button-bg)`, `var(--fg)` | every action of a page: `check now`, `add branch`, `upload SBOM`, the forms' submits, the rows' actions, the sign-in providers, a download |
| `.btn.quiet` | `var(--float-field-bg)` | the actions of a dialog, on the floating window |
| `.btn.primary` | `var(--accent)` filled, `var(--bg)` text, `600` | the one way forward of a page: `ask about it` on a threat's page |
| `.btn.danger` | `var(--red-text)` filled, `var(--on-danger)` text | the action of the confirmation dialog, when it takes something away |
| `.btn.destructive` | `var(--red-text)` text, the 12% red tint under the pointer | the way into that dialog: `remove`, `delete`, `take back`, `no longer admin` |
| `.btn.on` | `var(--on-border)` border, `var(--tab-on-bg)` | a pill that is on: a followed threat |
| `.btn.more` | padding `.25rem .55rem`, `var(--muted)` until its menu opens | `…`, the menu of a branch's row |

`.trigger` is no style: it marks the `check now` buttons the dashboards' scripts look for.

`.icon-btn` is a button that is its icon alone: a `28px` square, no border or background, `var(--muted)`, `var(--fg)` on `var(--subtle)` under the pointer, its icon `16px`; `.icon-btn.small` is `24px` with a `14px` icon.  Under 900 px both are `36px`, for a finger.  It draws the fold and the row's add of a project's card, Ask's new conversation and its closings, the projects' panel's close, a threat's unfold, a group's member's removal and the copy of a revision.

`.link` is a button that reads as a link, for an action within a sentence or a row of words: `var(--link)`, underlined under the pointer, at least `24px` tall; `.link.destructive` is `var(--red-text)`.  A label holding a hidden file input, as the SBOM's `replace`, takes it too.

The icons of `#add` and `#sbom-open` are Lucide's `git-branch` and `upload` (Lucide 1.63.0), inline, `1.1em` square, stroked in `currentColor` at `--icon-stroke`, with `.35rem` between it and the text.

`button.row-add` is an `.icon-btn` on a project's `.project-head`, inside `.project-actions` between `.project-name` and `.project-totals`.  It holds the icon of `#add` or of `#sbom-open`.  Where the head wraps, the name takes the room left, so the buttons stay beside it however long the description runs, and the totals go under both.  `.project-actions` pushes itself right with `margin-left: auto`, so the totals after it give up theirs, and it is not drawn when neither button applies.

The totals of `.project-totals` line up from one project's card to the next.  `.project-branches`, the count of branches with the members and the failures after it, is at least `6.5rem` wide and right-aligned against the `9rem` `.sevbar`.  Its `.counts.fixed` take five tracks of `2.75rem`, wide enough for a count of four digits, and one of at least `3.65rem` for the suppressed tally.

The scroll buttons `#timeline button.scroll`, which hold Lucide's `chevron-left` and `chevron-right`, `1rem` square, are circles `1.5rem` across, `24px`, in the buttons' material.

### Icons

An icon is Lucide's, stroked in the colour of its text at `--icon-stroke`.  `svg.icon` draws one inline, `16px` where its place sets no size.  `.glyph` draws one with a style, as a mask of Lucide's path filled with `currentColor`, where a script builds the markup or the icon marks a state: `.glyph.star` (`.filled` when followed), `.glyph.chevron-down`, `.glyph.sort`, `.glyph.up`, `.glyph.down`, `.glyph.x`.  No icon is a character of a font.

### Menu

`.menu` wraps `button.btn.more` and `.menu-items`, which is `role="menu"`, its buttons `role="menuitem"`.  `.menu-items` hangs below the right edge of the button (`right: 0; top: calc(100% + .25rem)`), at `--z-popover`, with padding `.25rem`, radius `var(--box-radius)` and the material of the floating windows.

Menu items (`Enable`/`Disable`, `Notifications`, `Delete`) have no border, padding `.25rem .7rem`, size `--text-sm`, at least `28px` tall, left-aligned.  Their radius is `max(4px, calc(var(--box-radius) - 1px - .25rem))`: the menu's radius less its border and its padding, so that the highlight of an item follows the corner of the menu, and at least `4px`.  Under the pointer or the focus an item takes `var(--float-hover-bg)`.

`.menu-items button.destructive` is `var(--red-text)`, with the 12% red tint under the pointer or the focus.

The menu follows the WAI-ARIA menu button.  One is open at a time; a click outside `.menu` or Escape closes it.  ArrowDown or ArrowUp on `…` opens it with the focus on its first or last item, and a keyboard's Enter or Space on it opens it on the first; ArrowDown, ArrowUp, Home and End move the focus among the items; Escape closes it and gives the focus back to `…`, and Tab closes it.  `.more` carries `aria-expanded`, and an `aria-label` naming its branch.

### Selects and inputs

Every field of every page and dialog, `input` but a checkbox, a radio button and a file picker, `select` and `textarea`, takes one rule, under `:where` so that a place's own rule outranks it:

- background `var(--field-bg)`: `var(--card)` on a page, `var(--float-field-bg)` in a `.modal` and in `#finder`
- border `1px solid var(--line)`, radius `var(--field-radius)`
- size `--text-sm`, padding `.25rem .4rem`, and `1.2rem` on the right of a select for its arrow
- as tall as a button: `min-height` of the button's line, padding and borders

`#timezone` and `#theme` are padded as [Header and brand](#header-and-brand) says; `.branch-picker select` is in `--mono`; the inventory's search field is larger, `1rem` padded `.45rem .7rem`, as it leads its page.

The branch filter, labelled `filter`, submits its form on change.  It lists `all`, `added`, `requested`, `SBOMs`.

On the branch dashboard, `.branch-picker`, labelled `branch`, follows the branch filter in `nav.branches`.  Its `select#branch` lists the branches of the repository, the current one selected, and a branch a request created followed by `(requested)`.  Choosing a branch loads its dashboard.

In a dialog, a `.field`'s input, select or textarea is block-level, full width, padded `.3rem .5rem`, `.65rem` above the next field.  Textareas resize vertically only.  A `.segmented` switch in a dialog's `.field`, as `#image-modes`, sits under its label as an input does, `.25rem` below it and `.65rem` above the next field, and wraps on a phone; its buttons are told apart by `data-mode`.

A form on one line is `.form-inline`: its fields each in a label, then its button, wrapping where the page is narrow, padded `.75rem` and `--gutter`.  A label of such a form is in lower case, `var(--muted)` at `--text-sm`; a label of a dialog's field is a sentence, its first word capitalised.

`.field.loading::after` draws a spinner at the right end of a field whose list is being read: `.75rem` square, `2px solid var(--line)` ring with a `var(--accent)` top arc, `spin .8s linear infinite`.

### Pickers

`.picker` is a bordered list (`max-height: 9rem`, `overflow-y: auto`, radius `var(--field-radius)`), hidden when empty.  Its items are full-width buttons or labels with padding `.2rem .4rem`, radius `--badge-radius`, `var(--float-hover-bg)` under the pointer; the selected repository (`button.on`) takes the accent tint.

`.picker.targets`, in the notifications dialog, holds a target a row: its name, then `Send a test`, a `.link`, and `Remove`, a `.link.destructive`.

### Badges and counts

A badge is a short mark beside what it qualifies.  The kinds share one rule: `display: inline-block`, padding `.05rem .45rem`, a `1px` border, size `--text-xs`, weight `600`, no wrap, radius `--badge-radius`, or `--pill-radius` for a mark of a kind or a state.  Each kind sets only its look:

| Look | Badges |
|---|---|
| filled | `.sev` (its own size, below), `.new` on `var(--failure)` in `var(--on-failure)` |
| outlined | `.tag` (`var(--fg)`, mono, Lucide's `tag` icon), `.vex` (red when `.conflict`, dashed and faded when `.unauthoritative`), `.tool-kind` (`.acts` in `--on-border`), `.maturity` (`HIGH` in `--high-text`, `MEDIUM` in `--medium-text`, `OK` on `--clean`), `.alert-state` (in the colour of what it asks), `.article-ids span` (mono) |
| outlined on a tint, a pill | `.kev`, `var(--red-text)` over its 12% tint |
| soft tint | `.kind` (`.admin` in the accent's tint, `.owner` filled with the accent), `.tag-soft` (an ecosystem, a provider's kind, "from config.yaml"), `.evidence-item > b`; `.origin`, an article match found in the articles already read, in the accent's tint; `.status`, a pill: `.confirmed` green, `.unconfirmed` in `--warning-fg` on `--warning-bg` |
| dashed | `.requested`, `.repeat`, `.exposure` (an article match whose package the branch no longer installs) |

`.sev` is the level's badge: `min-width: 1.9rem`, padding `.05rem .4rem`, size `--text-sm`, radius `--badge-radius`, centred, see [Severity badges](#severity-badges-sev).

`.counts.fixed` is a grid of `repeat(5, minmax(2.1rem, max-content)) max-content`: one column per level, then the suppressed tally; a count of three digits or more widens its column rather than wrap.  A level at zero shows `.sev.zero` so the columns stay aligned across rows.  The suppressed tally has `margin-left: .3rem; margin-right: .6rem`.

On the branch dashboard, `countsRow` builds `.counts` without `fixed`, with only the levels above zero, or `.sev.none` reading `No vulnerability`.  When findings are suppressed, it appends `label.sev.ignored.shows-ignored`: a checkbox and `<n> ignored`, which shows or hides the suppressed rows.  Its border is transparent.

### Grid table

`.grid` has collapsed borders, and takes the width its columns need: a box around one (`.wrap`) is `fit-content`, and `#list .grid` is full width.  Every cell has padding `.55rem .9rem`, left-aligned, and a bottom border `var(--line)`.

- `th`: `var(--muted)`, `--text-sm`, `600`, uppercase, `.04em`
- `th svg`: a Lucide icon before a heading, `.8rem` square with a `.3rem` margin, the width of the dot and its margin, so that the heading of the branches stands in line with the names.  The icons of the branches' table are `git-branch` (Branch), `clock` (Checked) and a shield with a question mark (Result).  In the findings table, `app.js` draws `package` (Package), `message-square-warning` (Advisory) and `square-text` (Source)
- `tbody tr:hover`: background `var(--card)`
- `td.failed`: `var(--red-text)`, `max-width: 40ch`, one line with an ellipsis
- `td.action`, `th.action`: `width: 1%`, no left padding, no wrap; children separated by `.4rem`
- dates, the first column and the second body column do not wrap
- in the boxes, `#list` and `.findings`, every cell has padding `.55rem .6rem`; in `#list` no cell wraps
- `tr.suppressed`: `var(--muted)` text

In the global table, each branch name is preceded by a `.dot` (`.7rem`).  The dot is `visibility: hidden` except with `running`, so the names stay aligned.

The findings table and the global table are each wrapped in `.wrap`, a box with a `var(--box-border-width) solid var(--box-border)` border, the radius `var(--box-radius)` and the background `var(--box-bg)`; a row under the pointer takes `var(--box-hover-bg)`.  The line under each row is a 1px background of its cells in `var(--line)`, not a border, and stops 10px short of each side of the box; the last row has none.

The box of the findings table, `.wrap.findings`, scrolls with `overflow-x: auto`.  Above it a `.table-count` says how many findings are shown, with a `.btn.table-clear` that clears the filters while any is set.  The table, `.findings-table`, sorts from a `.column-sort` button beside each heading and filters from a second heading row, `tr.column-filters`, as every other table does: the button, the count and the clear button come from `sortButton`, `sortBeside`, `sortShown` and `tableCount` in `ui.js`, which `tables.js` uses too.  Its sorting and filtering are its own, for the severity sorts by level, the advisory matches its aliases, and the filters outlive the check, kept as the timeline moves.  The box of the global table does not scroll, so that the menu of a branch hangs out of it.

The table of the branches, `#list .grid`, uses `table-layout: fixed`: its headings carry `col-branch`, `col-checked`, `col-result` and `action`, and the last three are `15rem`, `17rem` and `9.5rem` wide, `10.5rem` and `12rem` for the second and third under 1100 px.  A column's width or alignment is set by its class, never by its place, and `tables.js` gives each filter the classes of its heading.  Under 700 px its head is hidden and each row is a card of its own.

The findings table sizes its columns by what they hold.  The Installed and Fixed in cells and headings, `.version`, stand against the right edge of their column.  A hidden suppressed finding is a collapsed row (`visibility: collapse`), which keeps its part in the widths.  Cells break long words with `overflow-wrap: break-word`.

### Timeline

`#timeline` is a flex row: a `.side` column (the button to older checks and the left scale), `ol#points`, a `.side` column (the button to newer checks and the right scale).  No line runs under it.  `#timeline-toggle`, in `nav.branches`, folds it, and the choice is kept in the browser.

`#points` always shows its horizontal scroll bar (`overflow-x: scroll`), so that the timeline keeps its height whether or not its checks overflow it.

`#points` scrolls horizontally, oldest check on the left.  A 1 px rule in `var(--line)` runs behind the points at `.72rem` from the top (`linear-gradient(var(--line), var(--line)) no-repeat 0 .72rem / 100% 1px`).

Each point is a `<button>` in a column: the dot (`::before`), the date label (`--text-xs`, `var(--muted)`), and the selection triangle (`::after`).  A day is written once, under its last check, as `MM-DD`, or `MM-DD · n` when it had n checks; its other points have no label, and every point keeps its state and date in its `aria-label`.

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

`svg#graph` lies under the points, `10rem` high, absolutely positioned at the bottom of `#points`, which reserves `padding-bottom: 10.4rem`.  It draws one `path` per level, `stroke-width: 1.5`, round joins and caps, stroked in the level's token.  The worst level is drawn last.  Levels on the same count are drawn 1.5 px apart, the worst highest, so that each shows.  The graph is 96 px wider than its last point, and each line ends there on its count and level (`text.end`, `--text-2xs`, weight 650, in `--level`), the labels kept 11 px apart.  7 px are kept above the top and below none, so that a line at either and its label are not clipped.

Each `.side` column holds an `svg.scale`, `10rem` high: an axis and ticks in `var(--muted)`, `stroke-width: 1`, and numbers at `.6rem`, `tabular-nums`.  Its top is two to four equal steps of 1, 2 or 5 times a power of ten.

### Graph tooltip

`#graph-tip` is `position: fixed`, `pointer-events: none`, placed 6 px under the graph and centred on the check.  It has padding `.35rem .6rem`, border `1px solid var(--float-border)`, radius `var(--radius-tip)`, the material of the floating windows, size `--text-xs`, no wrap, at `--z-tooltip`.

Content:

- `.state`: `<status> — <date>`, in `var(--muted)`
- for a succeeded check that found something, `.total`, their number in bold, then one line per level: a `.swatch` (`.6rem` circle in the level's token) and `<count> <level>`
- for one that found nothing, `.none`, `no vulnerabilities` and a check mark in `var(--clean-text)`

It shows on hover of a point, and on hover of the graph within 12 px of a succeeded check.

### Result panel

`#result` holds the check date as `h2`, centred, then `.meta`: a flex row centred horizontally and vertically, `var(--muted)`, with `·` separators in `var(--line)`.  It carries, in this order, the revision (`.revision`: a `.num` link to the commit showing the first 7 characters of the revision, then `button.copy`, an `.icon-btn.small` holding Lucide's `copy` icon, `1em` square, which copies the whole revision), the tags, the counts, the scanner version, the pull request link (`a.asked-by`), the `SBOM` and `SPDX` links, which download the check in those forms, and the `check now` button, a `.btn.trigger`.

A failed check shows `#result .failed`: monospace at `var(--mono-size)`, `white-space: pre-wrap`, padding `.7rem .85rem`, radius `var(--box-radius)` as the box of the findings table, on the 16% red tint.

### Dialogs

Every dialog is a `<dialog class="modal">` opened with `showModal()`, and is styled by that class, never by its id:

| Dialog | Purpose | Width |
|---|---|---|
| `#notice` | a message with an `OK` button, from `notice()` | `.modal.compact`: as wide as what it says, `32rem` at most |
| `#confirm` | the question before an action that takes something away, from `confirmAction()` | `.modal.compact` |
| `#adder` | adding branches: repository picker, branch picker, e-mail and Google Chat fields | `.modal`: `min(32rem, 92vw)` |
| `#notifier` | who a branch notifies: a switch per medium, each with its targets, a test and a way to add one | `.modal.wide`: `min(40rem, 92vw)` |
| `#sbom-uploader` | uploading an SBOM: its project, subject, version and file | `.modal` |
| `#image-watcher` | watching a container image: its project, image, name, the tags followed, platform, e-mail and Google Chat fields; opened from a branch's menu, its watch, to change or to stop | `.modal` |
| `#tag-watcher` | watching a repository's tags: its rules, a `.tag-rule` box each, e-mail and Google Chat fields, a preview; opened from the dashboard's bar, with the repositories to choose from, or from a repository added by hand in the settings, to make, change or stop the watch | `.modal.wide` |
| `#icon-setter` | a project's icon: a file or a Gravatar | `.modal` |
| `#provider-setter` | a model provider: its preset, name, kind, address and key | `.modal` |
| `#repository-setter` | adding a repository by hand, one step at a time: how it is reached, its public key, its branches | `.modal.wide` |
| `#finder` | finding a page, project, branch, threat or package by name, opened from the sidebar or with ⌘K or Ctrl K | `min(40rem, calc(100vw - 2rem))`, a palette of its own |

They share:

- border `1px solid var(--float-border)`, radius `var(--box-radius)`, padding `--gutter`; `#finder` takes `var(--radius-float)` and no padding, its field and its list having their own
- the material of the floating windows, text `var(--fg)`, and `--field-bg` at `var(--float-field-bg)`
- backdrop `var(--dialog-backdrop)`
- `h2` at `--text-lg` with margin `0 0 1rem`, `h3` at `--text-base`, `p.muted` at `--text-md`, a failure in a `p.failed` with `role="alert"`, a warning in a `.warning.inline`
- `.actions`: a flex row aligned to the right, gap `.5rem`, of `.btn.quiet` buttons

`confirmAction({title, detail, action, danger})`, in `ui.js`, asks before every action that takes something away or changes who sees what: deleting a branch, removing a person, a role, a group, a member, a grant, a project, an icon, a provider, a source, a repository, a VEX, a conversation or a token, moving a repository, making or unmaking an admin, making a new key and forgetting a host's keys.  Its question names what it acts on in bold, a `p.muted` says what goes with it, `Cancel` holds the focus, and the action is a `.btn.danger` when it takes something away, a `.btn.quiet` otherwise.  No page asks through the browser's own `confirm()`; a test holds every script to it.

`#adder`, `#sbom-uploader` and `#image-watcher` hold their form in `#adder-form`, `#sbom-form` and `#image-form`, and a landed message beside it in `#adder-landed`, `#sbom-landed` and `#image-landed`, hidden until a dialog opened from a project's row is told that what it added is in another project.  The form then gives way to one paragraph, `role="status"`, margin `0 0 1rem` at `--text-md`, and a Close button in `.actions`, which takes the focus, and the heading says where it landed.

### Warning lane

`.warning` is a `div` with `role="alert"` under the header, rendered when the server reports a warning.  It spans the page width with padding `.5rem` and `--gutter` and a bottom border `var(--line)`.  Its colours are `--warning-bg` and `--warning-fg`, and the configuration keys it names are `code`, through `codeSpans`.

Within a form or a dialog, as in `#adder` and on the sign-in page, the same warning is a `p.warning.inline`, through `codeSpans` too: margin `0 0 1rem`, padding `.5rem .75rem`, no border, radius `var(--field-radius)`.

### Reload notice

`button#reload-notice` (`Reload the page`, title `The server runs another version of this page`) is hidden by default.

Placement:

- `position: fixed`, `top: 72px`, 8px under the line under the header, centred with `left: 50%; transform: translateX(-50%)`
- `z-index: var(--z-popover)`
- `max-width: calc(100vw - 32px)`

Look:

- pill with padding `8px 18px`, radius `--pill-radius`
- the material of the floating windows, border and text `var(--red-text)`
- `--text-sm`, `800`, uppercase, `letter-spacing: 0.04em`

`layout.js` fetches `/v1/build` on load, on window focus, on `visibilitychange`, and every 5 s while the tab is visible.  The first answer records the build.  The button shows when a later answer reports another build, and a click reloads the page.

### Flow diagram

The graph page shows the flow when `flow`, the third button of the `.segmented` switch `#graph-view`, is pressed.  `[hidden]` hides `.graph-wrap`, whose own `display` would show it otherwise.  `.graph-bar.flow` hides the bar's fields and keeps the switch, which comes first in the bar so that it stays in its place in every view.

`svg#flow` is a `.wrap` box, as wide as the page but at least 640 px, which a phone scrolls across, at `--text-sm`.  It holds three columns, ecosystems, packages and repositories, with one scale for all of them.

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

`--signin-plate` is a token a theme may set where its ground is too light for its text; no theme sets it now, light-green's ground having been darkened for its text, so every theme uses `--bg`.

At `900px` or less the drawing is not displayed, and the plates lose their ground and padding, so the brand and the pitch are plain text on the panel.

## Other pages

The pages this document does not take component by component build on the same tokens, and `app.css` holds what they add:

| Where | What it adds |
|---|---|
| every page | `.sidebar`, with `.sidebar-top`, `.sidebar-menu`, `.finder-open`, `nav.site`, `#nav-projects` and `.sidebar-foot`, with `.sidebar-collapse`; `.swatch`, under [A project's mark](#a-projects-mark) |
| both dashboards | `.sevbar`, `.segmented`, `.page-tabs`; on the global page `.overview` and its `.tile`s, and `.project-card`, which folds, with `.project-head`, holding `.project-actions`, and `.project-body`; where no branch is listed at all, `.empty-note.start`, the dashed `.empty-note` holding a line in `var(--fg)` and the first steps under it, centred and at most `40rem` wide; on a branch's page `.branch-band`, its `.band-findings` and `.band-facts` in one band over the tabs, and the findings, one `table.grid` of every ecosystem's, which `tables.js` sorts and filters |
| `threats.html`, `threat.html` | `.page-intro`, the filters and their `.pill`s, folded behind `.btn.filters-open` on a phone, `.meter`, `.triage-form`, `.note-form`; the list `.threat-list`, a `.threat-row` each, its `.threat-row-detail` fetched and unfolded under it the first time it is opened, its columns named by their `col-` classes; on a threat's page, `.threat-detail`, `.threat-name`, the threat's name, which is no second `h1`, `.threat-facts`, and the sections titled by `.list-title` |
| `advisories.html`, `articles.html`, `research.html` | `.page-intro`; tables in a `.wrap.wide`, the width of the page, and on research `.funnel`; the parts under the main table, the feeds, the sources, the articles read and a campaign's findings, each a `.more-section` under a `.list-title`, a folded one with the title as its summary; the article watch's matches in `table.article-matches`, two columns: `td.article-match`, `19rem`, holding the severity and the date, the repository and branch, the package and version, the fixed version and the file, a line each, then `td.article`, its title in bold, a link to the article that opens another tab, over `.article-ids`, a bordered monospace badge per id, the summary at most `80ch`, and `.article-read`, small and muted; on a phone the match stands over its article.  A link to another site opens a new tab and says so with `a.external`'s icon |
| `sbom.html` | `nav.sbom-nav`, led by the project's mark as the branch's lane is; the band `.sbom-summary`, its `.sevbar` painted from `data-grow`; the tabs of the branch page; `.sbom-chart` holding `svg#sbom-chart`, a component to a `path.arc` filled by severity or in the clean colour lighter outwards (`.depth-N`), a group in the muted colour, and a `.centre` in the surface colour ringed by severity, beside `.sbom-detail` and under it on a phone; `table.sbom-components`, a row unfolding into `.sbom-facts`; `table.sbom-found`, `table.sbom-stated`; `.sbom-counts`, a headed table each |
| every page | `tables.js` gives each `table.grid` with one heading row a `.column-sort` button beside each heading, a `24px` square holding `.glyph.sort`, then the arrow of its order, placed by `sortBeside` in a `.sort-keep` span that never wraps, with the heading's last word and, for a one-word heading, its icon, `aria-sort` on the heading, and a `tr.column-filters` under them, in `var(--subtle)`, a field or a menu a column, shown from two rows, each filter taking its heading's classes; `.table-count` above the box says how many rows the filters show, with a `.btn.table-clear` that clears them; a row they leave out takes `.filtered-out`.  `data-plain` keeps a table from them, and `data-sorted`, `up` or `down`, on a heading opens the table sorted by that column, as the weekly report's vulnerabilities open newest first.  A table a page replaces with a fresh copy, as the dashboard does while a check runs, keeps its filters and its order, by where it stands and what its headings say.  In the fixed columns of `#list` and `.threat-list` a field takes the width of its column |
| `inventory.html` | its search, a `.form-inline.inventory-search`, `.package-card`, and before a search `.spreads` with its `.spread-list` |
| `machines.html` | `.bar` holding **add machine**, `.page-intro`, `table.machines`, a machine to a row, its last report's time over who sent it, its last check in `td.result`, a link to that check on the machine's page holding a `.sevbar` over its `.counts`, as on the repositories page, or `a.failed` to a failed check, its token's first characters under its name in the mono face, its two buttons in a `.row-actions` grid, one over the other, stacking into a block on a phone; `#machine-adder`, a `.modal` with a `.project-choice`, and `#machine-command`, a `.modal.wide` showing the commands once, `.token-once` on the warning tokens over `.machine-command` blocks of `.code` with their `.btn.copy`, made by `copyable()`, which wrap rather than scroll, and a `role="status"` line saying when the machine reported and what its check found |
| `graph.html` | `.path-node`, and the views of `graph.js`, `paths.js` and `flow.js` |
| `ask.html` | `.ask-page` with `.ask-history`, headed by `.ask-history-heading` and the `+` of `button.ask-new`, and its `.ask-list`, `.ask-thread` of `.ask-turn`s, each an `.ask-q` and an `.ask-answer`, `.cite`, `.ask-card` beside the answer (a sheet on a phone), `.ask-evidence`, and the `.ask-composer` kept at the foot |
| `projects.html`, `access.html` | `.page-intro`, `section.project`, `section.group`, the parts of a card under an `.eyebrow`, the forms as `.form-inline`, the rows of `tr.role`, each named in a `.role-name` over what it is for, in `small.muted`; the take-backs and removals as `.btn.destructive`, a member's removal an `.icon-btn.small`; on the projects page `#icon-setter`, under [A project's mark](#a-projects-mark) |
| `settings.html` | `.page-intro`; `.settings-tabs`, a `.page-tabs` row of buttons (repositories, registries, models, articles, webhooks, MCP) run by `tabs`, each showing one `[data-panel]`, the one shown kept in the address so that a change, which loads the page again, comes back to it; `table.incoming-webhooks`, a forge to a row with its address, the hosts of its repositories in a field whose placeholder is its public host, a `.failed` line under it while it acts for none, the events it acts on as checkboxes and its secret's last characters, `form#outgoing-webhooks` in the shape of `form.add-source`, for an owner, and for anyone else `p.outgoing-hosts`, the hosts in the mono face, and `#webhook-secret`, a `.modal` showing a secret made, once, in read-only fields in the mono face; `table.registry-logins`, a registry's login to a row, its host and user in the mono face and its secret's last characters, and `form#registry-login` in the shape of `form.add-source`, its projects a `fieldset.login-projects` of checkboxes on a line of their own, at `--text-sm`, which a row's **change** fills; `table.manual-repositories`, a repository added by hand to a row, its address and keys wrapping anywhere, stacking into a block on a phone, and `#repository-setter`, whose steps (`#repository-access`, `#repository-key`, `#repository-branches`) show one at a time, its methods in `.provider-presets` tiles, its public key in a read-only `textarea` in the mono face and its branches in a `.picker` of checkboxes; `table.model-tasks`, a task to a row that stacks into a block on a phone, each model it falls back on a `tr.model-fallback` under it, joined by a dashed rule, its `.fallback-when` indented, built on the page from the task's `template.fallback-row` by `.add-fallback`, `.provider-cards` holding `.provider`, and `#provider-setter` with its `.provider-presets`; the article watch's `form.article-watch`, a `table.article-sources` for the sources a template reads and one for those the model reads, a source to a row, its `.source-template` the menu of what reads it, at `--text-sm`, its `.source-state` a dot (read, failing, paused), stacking into a block on a phone, `form.add-source`, and `#source-catalog`, the catalog's sources in two `.picker` lists of checkboxes, by what reads them, each scrolling on its own up to `14rem`; the MCP tab's `.mcp-settings`, holding the `.mcp-connect` block of `connect.html` on the text's margin, then the tools an agent may call as the API page's `.routes` of `.tool`, without their parameters |
| `glossary.html` | `.glossary-section`, titled by `.list-title`, `.glossary-term`, and the index of the sections, a `.chip-nav` |
| `api.html` | `.docs`, `.docs-index`, a `.chip-nav`, `.docs-section` titled by `.list-title`, `.code` with its `.btn.copy`, made by `copyable()` in `ui.js`; `.mcp-connect`, the block `connect.html` defines and `connect.js` runs, which the settings' MCP tab shows too, holding `.token-form` (a `.form-inline` on the text's margin), `.token-once` on the warning tokens, `.tokens` scrolling inside its `.wrap`; `.routes` holding `.route` and `.method`, `.tool` with `.tool-kind` and `.params`, `.skill` |
| `login.html` | `.signin-split`, `.signin-about`, `.signin-brand`, `.signin-pitch`, and `.signin-art`, under [Sign-in drawing](#sign-in-drawing) |

### A project's mark

`.swatch` is a project's mark: the first letter of its name, white, on `var(--swatch)`, the project's colour.  What is in no project is `.swatch.none`, a `?` in a dashed square.  One template, `projectMark` in `layout.html`, draws every mark the server renders, and `layout.js` draws the sidebar's the same way.

| Place | Size | Radius |
|---|---|---|
| sidebar, threats, a threat, one list on the repositories page | `18px` | `5px` |
| `nav.branches`, the lane of a branch's dashboard and of its SBOM | `24px` | `6px` |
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
| `--critical` | `#b42fb8` |
| `--high` | `#d6334a` |
| `--medium` | `#ec9a45` |
| `--low` | `#ad5f26` |
| `--unknown` | `#a3a39c` |
| `--clean` | `#a8dca8` |

### Accent, failure and warning

| Token | Value |
|---|---|
| `--accent` | `#286199` |
| `--link` | `#2f72b5`: the accent's hue, brighter |
| `--link-hover` | `#2b7fdc`: a saturated blue, for a link under the pointer; set for light alone, apart from its main rule |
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
| `--button-hover-bg` | `#f1f1ee`: the card, a step darker |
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
| `--button-hover-bg` | `#f2f2f2`: the card, a step darker |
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

The band over a branch's tabs (`.branch-band`) is drawn as a box, and takes the same tokens, with `--medium-text` `#936410` and `--high-text` `#b15053`.

A menu in a box (`.wrap .menu-items`) takes back the text of the page: `--fg` `#f0f0f0` and `--red-text` `#ffb0a0`.

So does a score card (`.overview .tile`), which is a box on the page's own colours: `--fg` `#f0f0f0`, `--muted` `#dde3f0`, `--line` `rgb(255 255 255 / .18)`, `--accent` `#c4dcff`, `--link` `var(--accent)` and `--red-text` `#ffb0a0`, with `--box-border` `rgb(168 240 192 / .3)` and `--tile-hover-border` `rgb(168 240 192 / .7)`.

## Light-green theme

File: `static/themes/light-green.css`.  Selector: `:root[data-theme="light-green"]`.  `color-scheme: dark`: lighter than dark-green, it is still a ground that light text stands on, so the browser's own controls, scroll bars and fields take their dark form.

Light-green is a copy of [dark-green](#dark-green-theme): every token, and the tokens of the boxes and of their menus, have the value they have in dark-green, except `--tip-bg`, which it leaves unset, so that a tooltip takes `--float-bg`, and these, which keep every text of the page at 4.5:1 or more where the page is lightest, at its upper left:

| Token | Value |
|---|---|
| `--bg` | `#22646f`: lighter than dark-green's, and dark enough for its light text |
| `--fg` | `#ffffff` |
| `--muted` | `#eef2f8` |
| `--accent`, so `--link` | `#e0edff` |
| `--red-text` | `#ffdcd4`; `#ffdcd4` too in a menu in a box |
| `--medium-text`, `--high-text` | `#ffe4a8`, `#ffdcdc` |
| `--float-bg` | `color-mix(in srgb, #1a6370 85%, transparent)` |
| `--header-bg` | `color-mix(in srgb, #1c6f8d 72%, transparent)` |
| `--timeline-bg` | `color-mix(in srgb, var(--bg) 86%, black)`: opaque, so the page's gradient does not show through it |
| `--page-image` | `linear-gradient(110deg, rgb(255 255 255 / .05), rgb(0 0 0 / .15) 60%)`: the page is `--bg` lightened by 5% of white at the upper left, darkened by 15% of black from 60% of the way to the lower right; the angle is near horizontal, so the shade changes mostly from left to right |

Measured on the page at its lightest, `--fg` is 5.98:1, `--muted` 5.33:1, `--link` 5.05:1 and `--red-text` 4.69:1.

The page's header (`.page > header`), the lane of the branches, the bar of the global dashboard and the area under the timeline show the page's gradient, fixed to the window, without `--header-bg` and with `--result-image: none`, so the gradient runs on from one to the other, under the opaque timeline.  It has no rule for the score cards, which keep the tokens of the boxes.

<!-- Local Variables: -->
<!-- eval: (rainbow-mode 1) -->
<!-- End: -->
