# AskWall icons

The network boundary mark and toolbar drawings in `askwall/` are original
AskWall artwork, licensed under GPL-3.0-or-later. The dot represents an app.
The two sides represent its network boundary. The icon is orange when
protection is active. See the tooltip for the verified state.
Each ICO includes ten sizes from 16 through 256 pixels.
The application embeds these assets at build time.

To regenerate the artwork, run `node render.cjs sharp OUTPUT` with the
`sharp` package available and an existing empty OUTPUT directory.
The generator refuses to overwrite files. Node is optional for the Rust build.

## Historical artwork

The following credits cover earlier assets still present in the development
tree. They are excluded from the program and source packages.

Vendored from upstream [henrypp/simplewall](https://github.com/henrypp/simplewall) (GPL-3.0-or-later)
and [FamFamFam Silk icon set](https://famfamfam.com/lab/icons/silk/) by Mark James (CC-BY 2.5).

Two distinct license boundaries — keep them straight when redistributing:

## App icons (this directory)

| File       | Source                          | License           |
| ---------- | ------------------------------- | ----------------- |
| `100.ico`  | henrypp/simplewall `src/res/`   | GPL-3.0-or-later  |
| `101.ico`  | henrypp/simplewall `src/res/`   | GPL-3.0-or-later  |

These are upstream simplewall's own application icons. As a GPL-3.0
fork-as-port, amwall inherits the right to redistribute them
under the same license that already covers the rest of the codebase.

## Toolbar / UI glyphs (`silk/`)

Files in `silk/` are from the FamFamFam Silk icon set by Mark James.
Licensed [Creative Commons Attribution 2.5](https://creativecommons.org/licenses/by/2.5/).
Attribution is required and is provided in the repo-root `NOTICE` file.

| File                            | Used in upstream for           |
| ------------------------------- | ------------------------------ |
| `accept_button.png`             | "Enable filters" toolbar btn   |
| `arrow_refresh.png`             | Refresh                        |
| `cog_edit.png`                  | Settings                       |
| `cross.png`                     | Close / cancel                 |
| `cross_shield.png`              | Filters disabled state         |
| `delete.png`                    | Delete row                     |
| `error.png`                     | Error notification             |
| `eye.png`                       | Show packets log               |
| `note.png`                      | Notification                   |
| `page_white_delete.png`         | Clear log                      |
| `page_white_magnify.png`        | Show log                       |
| `plus.png`                      | Add app / Create rule          |
| `resultset_next.png`            | (unused upstream — kept anyway) |
| `tick_shield.png`               | Filters enabled state          |
