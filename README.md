# Naslab

**Answer a few questions, get a finished Nessus plugin.** Naslab generates a complete custom NASL plugin from what you tell it (a page and a text, a version, a command, a registry value…), tells you in plain language what is wrong with it as you type, runs it against a target and installs it into Nessus. It ships 12 generators, 23 checks and 32 explained functions, and sits at 0 % CPU when idle.

Naslab is a small native Mac app for people who write a custom Nessus plugin a few times a year and have to relearn NASL every time. It replaces the copy-an-old-plugin-and-hope routine. The name is short for "NASL lab".

- **Generated, not just scaffolded**: 12 kinds of check for web servers, network services, Linux and Windows; the plugin works as generated, with no line left to edit, the report texts written for you and a free script ID chosen.
- **Problems explained, not just flagged**: each check says what is wrong, why Nessus cares and what to write instead; one click jumps to the line.
- **Help that follows the cursor**: put the cursor on `http_send_recv3` or `get_kb_item` and read what it does, with an example.
- **Always know the next step**: one sentence above the code says whether to fix, test or deploy.
- **Test without leaving the app**: runs `nasl` against a target on this Mac or on a remote scanner over SSH, and turns common failures into advice.
- **Deploy to every scanner in one click**: tick the scanners, read the exact commands before anything runs, get one result line per machine.
- **English and French**, following the language of macOS.

![Naslab — a plugin with its test result and no problems found](docs/screenshot-main.png)

### Support the project

Free and open-source 🙂 — if you feel like it, buy me a few tokens:

[![Buy me tokens](docs/buy-me-tokens.png)](https://paypal.me/lbenh)

**Contents**: [Create](#create-a-plugin) · [Check](#check) · [Understand](#understand) · [Test](#test) · [Deploy](#deploy) · [Settings](#settings) · [Shortcuts](#keyboard-shortcuts) · [macOS integration](#macos-integration) · [Install](#install) · [Build](#build) · [Release](#release) · [Limits](#known-limits) · [Project layout](#project-layout)

## Create a plugin

**New Plugin** (⌘N) asks three things: what to check, the details of the check, and what should appear in the report. Only the name is required.

| Group | Generator | What you give |
| --- | --- | --- |
| Web servers | Text in a web page | page, text, port |
| | Outdated version of web software | software name, page, pattern capturing the version, fixed version, port |
| | Sensitive file exposed | list of paths, port |
| | Missing security header | header name, page, port |
| Network services | TCP service banner | port, pattern |
| | Forbidden port open | list of ports |
| Linux and Unix | Output of a command | command, pattern, report when found or absent |
| | Setting in a file | file, pattern, report when found or absent |
| | Forbidden software installed | package name (rpm or deb) |
| Windows | Registry value | value path, comparison, expected value |
| | Forbidden software installed | program name |
| Other plugins | Knowledge base item | item, optional text |

- The synopsis, description and solution are proposed from your answers (shown in grey); type your own to replace them.
- Whatever you type is safe to embed: quotes and backslashes in your answers are escaped in the generated code.
- The script ID is the next free one of your folder, inside the range reserved for custom plugins (900001–999999). A clash with another plugin of the folder is refused.
- The generated code is commented step by step, so it stays easy to adapt.
- Plugins are plain `.nasl` files in a folder you choose (`~/Documents/Naslab` by default). Edits are saved automatically; files changed by another app are picked up without a refresh.

![Naslab — the new plugin assistant generating a version check from five answers](docs/screenshot-new-plugin.png)

## Check

Checks run as you type, on the file being edited and on every plugin of the folder (the sidebar shows a green, orange or red mark for each).

- **Structure**: unterminated strings, unbalanced parentheses and braces, missing description block, description block that does not end with `exit(0)`.
- **Identity**: missing, non-numeric, out-of-range or duplicate `script_id`; missing `script_name`, `script_category`, `script_family`, `script_version`, `script_copyright`; unknown category.
- **Report texts**: missing `synopsis`, `description`, `solution` or `risk_factor`; invalid `risk_factor`; missing `script_end_attributes()`.
- **Behaviour**: a plugin that never reports anything, legacy `security_hole()`-style calls, `display()` left in, no `include`, `=` used in a condition.

![Naslab — the checks panel listing the errors of an unfinished plugin](docs/screenshot-checks.png)

## Understand

The Help tab explains the function under the cursor (signature, what it does, an example), recalls the four parts of a plugin and lists the NASL operators that surprise people coming from other languages (`><`, `>!<`, `=~`, raw and interpreted strings).

![Naslab — the help panel explaining http_send_recv3 while a test runs](docs/screenshot-help.png)

## Test

- Enter a target at the bottom of the window and press **Test** (⌘R): Naslab runs `nasl -t <target>` on the plugin and streams the output. ⌘. stops it.
- Nessus can be on this Mac or on another machine: in that case the plugin is copied with `scp` and run through `ssh`.
- When a command fails, Naslab adds one sentence that says what to do (SSH key refused, sudo asking for a password, unreachable host, syntax error…).
- Only test against machines you are allowed to test.

![Naslab — a failed test with the syntax error reported by nasl](docs/screenshot-failed.png)

## Deploy

- **Deploy** (⇧⌘D) lists the exact commands before running them: copy into the Nessus plugins folder, then, if you leave the box ticked, stop Nessus, rebuild the plugin database (`nessusd -R`) and start it again.
- A plugin with errors cannot be deployed.
- **Several scanners at once**: list your other Nessus scanners in Settings (one SSH host per line) and the sheet offers them as destinations. They are handled one after the other; a failure on one does not stop the next, and a summary says which scanners are up to date.
- On this Mac the commands need administrator rights: macOS shows its own password prompt, Naslab never sees the password.

![Naslab — the deployment sheet listing the commands that will be run](docs/screenshot-deploy.png)

![Naslab — the result of a deployment](docs/screenshot-deployed.png)

![Naslab — the summary of a deployment to four scanners, one of them unreachable](docs/screenshot-fleet.png)

## Settings

- Where Nessus is: on this Mac (paths of `nasl`, the plugins folder and `nessusd`) or on another machine (SSH host, remote paths, sudo or not).
- Trusted mode (`nasl -X`), needed for unsigned plugins that use the network.
- The other scanners that receive plugins on deployment, with their remote paths.
- The working folder.

![Naslab — the settings window](docs/screenshot-settings.png)

## Keyboard shortcuts

| Shortcut | Action |
| --- | --- |
| ⌘N | New plugin |
| ⌘R | Test the plugin against the target |
| ⌘. | Stop the running command |
| ⇧⌘D | Deploy to Nessus |
| ⌘⌫ | Move the plugin to the Trash |
| ⌘1 / ⌘2 | Show the checks / the help |
| ⌘F | Find in the code |
| ⌘+ / ⌘- / ⌘0 | Zoom in / zoom out / actual size |
| ⇧⌘0 | Open the main window |
| ⌘, | Settings |

## macOS integration

- A menu bar icon opens the window, starts a new plugin, shows the About window and checks for updates. The app keeps running when its window is closed.
- The window remembers its size and position; the zoom (70 % to 200 %) is remembered and applies to the whole interface.
- Updates are delivered with Sparkle (**Check for Updates…**).

![Naslab — the About window](docs/screenshot-about.png)

## Install

Download `Naslab-x.y.z.zip` from the releases, unzip it and move `Naslab.app` to Applications. The app is signed but not notarized: the first time, right-click it and choose **Open**, or allow it in System Settings › Privacy & Security.

Naslab needs no special permission. To test and deploy it needs Nessus, either on this Mac or on a machine you can reach with `ssh` using a key.

## Build

Requires Xcode command line tools (Swift 5.9 or later).

```bash
./build.sh
```

The app is assembled in `build/Naslab.app`. The signing identity is read from a local `.identite` file (one line, the certificate name); without it the app is signed ad hoc.

`build/Naslab.app/Contents/MacOS/Naslab --check-templates` generates every kind of plugin, with ordinary and with hostile answers, and runs the checks on the result.

Demo mode shows invented plugins and never reads, runs or installs anything: `open build/Naslab.app --args -demoData YES` (add `-demoStage running|done|failed|deployed|fleet` to choose the state). `tools/screenshot.sh` retakes the screenshots of this page that way.

## Release

```bash
./release.sh 0.2.0
```

Sets the version, builds, zips, generates the Sparkle appcast, tags, pushes and creates the GitHub release.

## Known limits

- Naslab has been checked on its own screens and checks; the test and deploy commands have not yet been run against a real Nessus installation, so the default paths and `nasl` flags may need adjusting in Settings.
- The checks are static and deliberately simple: they catch structure and metadata mistakes, not every NASL error. `nasl` remains the judge.
- The generated plugins use functions and audit messages of the Nessus libraries (`http.inc`, `ssh_func.inc`, `smb_reg_query.inc`, `ver_compare`…) whose names can vary between Nessus versions; they pass Naslab's own checks but have not been run by `nasl`.
- Generation is rule-based: it covers the 12 kinds of check above, not a free-form description.
- Remote use needs key-based SSH; password prompts are not supported.
- Deployment is started by hand, one plugin at a time; all remote scanners share the same paths and sudo setting. Scanners managed by Tenable Security Center are better served by its own custom plugin upload.
- Rebuilding the plugin database restarts Nessus and interrupts running scans.
- Naslab is an independent tool, not affiliated with the publisher of Nessus.

## Project layout

| Path | Content |
| --- | --- |
| `Sources/Naslab/NaslabApp.swift` | App, menus, menu bar icon, updater |
| `Sources/Naslab/ContentView.swift` | Main window: sidebar, guide, output, checks and help panels |
| `Sources/Naslab/Sheets.swift` | New plugin assistant, deployment sheet, settings, About |
| `Sources/Naslab/CodeEditor.swift` | Editor: colours, line numbers, problem markers |
| `Sources/Naslab/Tokenizer.swift`, `Linter.swift` | NASL tokenizer and checks |
| `Sources/Naslab/Templates.swift`, `Help.swift` | Plugin generators and function reference |
| `Sources/Naslab/Engine.swift` | Test and deployment commands, local or over SSH |
| `Sources/Naslab/AppState.swift` | Working folder, editing, autosave |
| `Sources/Naslab/DemoData.swift` | Invented data for demo mode |
| `Resources/` | `Info.plist`, translations, icon |
| `tools/` | Icon drawing, screenshots, list of strings to translate |
