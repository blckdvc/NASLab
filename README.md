# NASLab

**Answer a few questions, get a finished Nessus plugin.** NASLab generates a complete custom NASL plugin from what you tell it (a page and a text, a version, a command, a registry value…), tells you in plain language what is wrong with it as you type, runs it against a target and installs it into Nessus. When no generator fits, describe the check in your own words and an AI model writes the plugin. It ships 17 generators, 23 checks and 32 explained functions, and sits at 0 % CPU when idle.

It does the same for compliance: create a custom `.audit` file from a few answers, or open an existing one, and NASLab checks its structure as you edit.

NASLab is a small native Mac app for people who write a custom Nessus plugin or audit file a few times a year and have to relearn NASL every time. It replaces the copy-an-old-plugin-and-hope routine. The name is short for "NASL lab".

- **Generated, not just scaffolded**: 12 kinds of check for web servers, network services, Linux and Windows, plus 5 software detections whose known CVEs are fetched from the NVD; the plugin works as generated, with no line left to edit, the report texts written for you and a free script ID chosen.
- **Or described freely**: write what you want checked in a few sentences; a Claude model writes the plugin with your own API key, and NASLab's checks review the result.
- **Audit files too**: create a custom compliance `.audit` file, add checks from 9 generators, or import an existing audit and find your way in it with the outline.
- **Problems explained, not just flagged**: each check says what is wrong, why Nessus cares and what to write instead; one click jumps to the line.
- **Help that follows the cursor**: put the cursor on `http_send_recv3` or `get_kb_item` and read what it does, with an example.
- **Always know the next step**: one sentence above the code says whether to fix, test or deploy.
- **Test without leaving the app**: runs `nasl` against a target on this Mac or on a remote scanner over SSH, and turns common failures into advice.
- **Deploy to every scanner in one click**: tick the scanners, read the exact commands before anything runs, get one result line per machine.
- **Managed scanners too**: build the custom plugin package Tenable Security Center expects and send it through its API; upload audit files to Security Center or Tenable Vulnerability Management.
- **English and French**, following the language of macOS.

![NASLab — a plugin with its test result and no problems found](docs/screenshot-main.png)

### Support the project

Free and open-source 🙂 — if you feel like it, buy me a few tokens:

[![Buy me tokens](docs/buy-me-tokens.png)](https://paypal.me/lbenh)

**Contents**: [Create](#create-a-plugin) · [Audit files](#audit-files) · [Check](#check) · [Understand](#understand) · [Test](#test) · [Deploy](#deploy) · [Publish to a console](#publish-to-a-console) · [Settings](#settings) · [Shortcuts](#keyboard-shortcuts) · [macOS integration](#macos-integration) · [Install](#install) · [Build](#build) · [Release](#release) · [Limits](#known-limits) · [Project layout](#project-layout)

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
| Software detection (for CVEs) | Version announced by a web server | software name, CPE, page, pattern capturing the version, port |
| | Version in a service banner | software name, CPE, port, pattern capturing the version |
| | Version of a Linux package | software name, CPE, package name (rpm or deb) |
| | Version printed by a command | software name, CPE, command, pattern capturing the version |
| | Version of a Windows program | software name, CPE, program name |

- The synopsis, description and solution are proposed from your answers (shown in grey); type your own to replace them.
- Whatever you type is safe to embed: quotes and backslashes in your answers are escaped in the generated code.
- The script ID is the next free one of your folder, inside the range reserved for custom plugins (900001–999999). A clash with another plugin of the folder is refused.
- The generated code is commented step by step, so it stays easy to adapt.
- Plugins are plain `.nasl` files in a folder you choose (`~/Documents/NASLab` by default). Edits are saved automatically; files changed by another app are picked up without a refresh.

![NASLab — the new plugin assistant generating a version check from five answers](docs/screenshot-new-plugin.png)

### Plugins that need to sign in

A plugin never holds a password: Nessus gives it the accounts entered in the **scan policy**, and the plugin reads them while it runs.

- **Linux / Unix and Windows generators** (and the package, command and Windows detections) use the scan's credentials: add an SSH account (Credentials › Host › SSH) or a Windows account (Credentials › Host › Windows) to the policy. The plugin depends on `ssh_get_info.nasl` or `smb_hotfixes.nasl`, which log in, and stops with "local checks not enabled" when no account worked.
- **Web generators** (page text, outdated version, sensitive file, missing header, web version detection) have a **Sign-in to the site** choice:
  - *None*: anonymous requests, as before.
  - *Scan HTTP credentials (Basic)*: the login and password of Credentials › Plaintext Authentication › HTTP, read from the knowledge base (`http/login`, `http/password`, stored by `logins.nasl`) and sent as an HTTP Basic `Authorization` header.
  - *Scan web session (login form)*: the same HTTP credentials with the login page, form and fields filled in the policy; `http_login.nasl` signs in and the plugin sends the session cookie it stored (`/tmp/http/auth/<port>`).
  - *Plugin's own credentials*: the plugin declares a **Login :** and a **Password :** preference (`script_add_preference`, the password one masked) that you fill in the scan policy, among the plugin's settings once it is deployed; it sends them as HTTP Basic. Use it when the account is specific to this check.
- **AI generation** follows the same rules: the model is told never to write an account in the plugin and is shown a web plugin that signs in.
- **Testing**: `nasl -t <target>` runs the plugin alone, without the login plugins and without the policy, so a plugin that needs an account stops at its sign-in step. NASLab recognises such plugins (SSH, Windows, web sign-in or plugin settings): a **Credentials required** badge appears next to the result, and the test output starts and ends with a warning that the result is not reliable. Check them in a real scan with the credentials set.

### Describe it freely (AI)

When none of the 17 generators fits, choose **Describe it freely (AI)** at the top of the list and write what the plugin must check: where to look, what is expected, what must be reported.

- The plugin is written by a Claude model (`claude-opus-5-5` by default, changeable in Settings) from your description, the script ID, the severity and the family. Nothing else is sent; your macOS account name is added to the copyright line locally.
- The model is given NASLab's own generated plugins as examples and is told to write read-only checks with the same library functions.
- The result goes through NASLab's checks before you see it; if they find errors, the model is asked once to correct them.
- It needs your own Claude API key (created on platform.claude.com), entered in Settings and kept in the macOS keychain. Usage is billed to your account.
- Always read a generated plugin before deploying it: the model can be wrong.
- To change a plugin made from a template or from the CVE lookup, right-click it in the list (or use the **Plugin** menu, ⇧⌘E) and choose **Edit…**. A yellow dot marks the template and category the plugin was made with, scrolled into view. The answers it was made from are kept as a comment at the top of the file and come back prefilled; **Update plugin** writes it again and puts the previous version in the Trash. Hand edits to the code are replaced (NASLab warns when it sees some). For a plugin made before 0.7 or by hand, NASLab guesses the template from the code and keeps its name, ID, severity and family. **Edit…** on a plugin written by the AI reopens its request.
- To start a plugin over, right-click it in the list (or use the **Plugin** menu) and choose **Regenerate with AI…**. The description it was generated from is kept as a comment at the top of the file and comes back prefilled, with its script ID, severity and family; for a plugin NASLab's AI did not write, its synopsis and description are used instead. The current version goes to the Trash, so it can be put back from the Finder.

![NASLab — describing a check freely for the AI generator](docs/screenshot-ai.png)

### Detect software and check its known vulnerabilities (CVE)

Two steps, so that one detection serves every vulnerability check of a product:

1. **Detect.** A *Software detection* generator writes a plugin that finds the version of a product (web server answer, service banner, rpm or dpkg package, command output, Windows installed programs). It reports the product, its version and its CPE as information, and records the version in the knowledge base under `NASLab/Software/<part>_<vendor>_<product>/<port>/<n>`. The CPE (`vendor:product`, as in the NVD, for example `apache:http_server` or `openssl:openssl`) names the product. For Linux packages, the upstream version is kept (no epoch, no distribution release).
2. **Look up the CVEs.** **Known vulnerabilities (CVE)**, under the detection generators, queries the National Vulnerability Database (NVD API 2.0) for the CVEs of a product, optionally for one version. Pick a product detected by a plugin of your folder (the lookup starts at once) or type its CPE; **Suggestions** searches the NVD product dictionary by name. Each CVE shows its CVSS score, whether CISA lists it as exploited, and the affected versions; uncheck those you do not want. **Generate the Vulnerability Plugin** writes a plugin that:
   - depends on the detection plugin of the folder and reads the versions it recorded;
   - carries the CVE IDs, the CVSS v3 vector of the most severe one, NVD links, the CPE and the publication dates; its severity is that of the most severe CVE;
   - holds the affected version ranges of every CVE kept, and reports for each install only the CVEs whose ranges include the version found.

Only the CPE and the version are sent to the NVD. Without an account the NVD accepts 5 requests per 30 seconds (NASLab waits and retries); a free NVD API key, entered in Settings and kept in the keychain, raises the limit. The CVE list is the one of the day the plugin was generated: generate it again to pick up newer CVEs.

## Audit files

Nessus compliance scans read `.audit` files: lists of checks (a setting in a file, the permissions of a file, a registry value…) that a host must pass. NASLab edits them next to your plugins.

- **New Audit File** (⇧⌘N) asks for a name and a first check; **Add a Check** (⌘K) appends another one to the open file, before its closing tags.

| Platform | Generator | Check type |
| --- | --- | --- |
| Linux and Unix | Expected setting in a file | `FILE_CONTENT_CHECK` |
| | Forbidden setting in a file | `FILE_CONTENT_CHECK_NOT` |
| | Output of a command | `CMD_EXEC` |
| | Owner and permissions of a file | `FILE_CHECK` |
| | Running process | `PROCESS_CHECK` |
| | Version of an RPM package | `RPM_CHECK` |
| Windows | Registry value | `REGISTRY_SETTING` |
| | Output of a PowerShell command | `AUDIT_POWERSHELL` |
| | Password policy | `PASSWORD_POLICY` |

- **Edit an existing audit**: **Import a File…** (⌘O) copies an `.audit` file into the working folder, for example one you downloaded from [tenable.com/audits](https://www.tenable.com/audits) (File › Browse Tenable's Audits… opens the page; the download itself is yours to do, under Tenable's terms). Files dropped into the folder appear by themselves.
- **Outline**: the third tab lists every check of the file by its description and type, with a filter; a click goes to the check. Checks inside an `<if>` are indented.
- **Checks as you type**: unbalanced or unknown tags, a missing `<check_type>`, a check without `type` or `description`, the fields a type needs (`file`, `regex`, `expect`, `cmd`, `reg_key`…), `<if>` without `<condition>` or `<then>`, `<condition>` and `<report>` without a valid type, a text whose closing quote is missing, the same description used twice.
- **Help** explains the tag, field or type under the cursor (28 entries).
- Large files are fine: a 1.5 MB audit of 4,000 checks is read in about 30 ms.
- An audit file is not tested with `nasl` nor installed like a plugin: upload it in a Nessus scan policy, Compliance tab, with credentials for the host. Test and Deploy are disabled for audit files.
- `build/NASLab.app/Contents/MacOS/NASLab --check-audit file.audit` runs the same checks from a terminal.

![NASLab — an audit file with its outline](docs/screenshot-audit.png)

![NASLab — creating an audit file from a first check](docs/screenshot-new-audit.png)

## Check

Checks run as you type, on the file being edited and on every plugin of the folder (the sidebar shows a green, orange or red mark for each).

- **Structure**: unterminated strings, unbalanced parentheses and braces, missing description block, description block that does not end with `exit(0)`.
- **Identity**: missing, non-numeric, out-of-range or duplicate `script_id`; missing `script_name`, `script_category`, `script_family`, `script_version`, `script_copyright`; unknown category.
- **Report texts**: missing `synopsis`, `description`, `solution` or `risk_factor`; invalid `risk_factor`; missing `script_end_attributes()`.
- **Behaviour**: a plugin that never reports anything, legacy `security_hole()`-style calls, `display()` left in, no `include`, `=` used in a condition.

![NASLab — the checks panel listing the errors of an unfinished plugin](docs/screenshot-checks.png)

## Understand

The Help tab explains the function under the cursor (signature, what it does, an example), recalls the four parts of a plugin and lists the NASL operators that surprise people coming from other languages (`><`, `>!<`, `=~`, raw and interpreted strings).

![NASLab — the help panel explaining http_send_recv3 while a test runs](docs/screenshot-help.png)

## Test

- Enter a target at the bottom of the window and press **Test** (⌘R): NASLab runs `nasl -t <target>` on the plugin and streams the output. ⌘. stops it.
- Nessus can be on this Mac or on another machine: in that case the plugin is copied with `scp` and run through `ssh`.
- When a command fails, NASLab adds one sentence that says what to do (SSH key refused, sudo asking for a password, unreachable host, syntax error…).
- Only test against machines you are allowed to test.

![NASLab — a failed test with the syntax error reported by nasl](docs/screenshot-failed.png)

## Deploy

- **Deploy** (⇧⌘D) lists the exact commands before running them: copy into the Nessus plugins folder, then, if you leave the box ticked, stop Nessus, rebuild the plugin database (`nessusd -R`) and start it again.
- A plugin with errors cannot be deployed.
- **Several scanners at once**: list your other Nessus scanners in Settings (one SSH host per line) and the sheet offers them as destinations. They are handled one after the other; a failure on one does not stop the next, and a summary says which scanners are up to date.
- On this Mac the commands need administrator rights: macOS shows its own password prompt, NASLab never sees the password.

![NASLab — the deployment sheet listing the commands that will be run](docs/screenshot-deploy.png)

![NASLab — the result of a deployment](docs/screenshot-deployed.png)

![NASLab — the summary of a deployment to four scanners, one of them unreachable](docs/screenshot-fleet.png)

## Publish to a console

Scanners managed by a Tenable console get their plugins from it: a file copied onto the scanner by hand may be overwritten. **Publish** (⇧⌘P) goes through the console instead.

| What | Tenable Security Center | Tenable Vulnerability Management |
| --- | --- | --- |
| Plugins | Builds the custom plugin package and sends it; the console installs it and pushes it to its managed Nessus scanners | Not offered: its documentation describes no import of custom NASL plugins |
| Audit file | Uploads it and adds it to the audit files of the console | Uploads it and shows the name to reference in a scan configuration |

- **The package**: a `.tar.gz` holding `custom_feed_info.inc` (a `PLUGIN_SET` date two minutes ahead, as the console asks) and `custom_nasl_archive.tar.gz` with the chosen plugins. NASLab writes the archive itself, in plain `ustar` format: Tenable's documentation says an archive made with the `tar` of macOS does not work.
- **Export the Package…** saves it for a manual import (username › Plugins › Upload Custom Plugins), with no API key needed.
- **Send** uses the API of the console: file upload, then `customPlugins/active/process` for plugins or `auditFile` for an audit. Plugins with errors cannot be chosen.
- The address of each console and its API keys are set in Settings; the keys are kept in the macOS keychain and sent only to that console, over HTTPS. For a lab Security Center with a self-signed certificate, tick **Accept a self-signed certificate** in Settings: NASLab then remembers the certificate presented on the first send (its SHA-256 fingerprint is shown) and refuses any other one until you forget it. The option is off by default and applies to Security Center only; on a network you do not control, the API keys could be intercepted during that first send.
- In Security Center the family of each plugin must be an existing family, and the account must be an administrator or Security Manager.
- For Tenable Vulnerability Management, NASLab does not modify any scan: it uploads the file and shows the `audits.custom.add` lines to put in the scan configuration.
- `build/NASLab.app/Contents/MacOS/NASLab --make-package out.tar.gz a.nasl b.nasl` builds the package from a terminal.

![NASLab — choosing the plugins to publish to Tenable Security Center](docs/screenshot-publish.png)

## Settings

- Where Nessus is: on this Mac (paths of `nasl`, the plugins folder and `nessusd`) or on another machine (SSH host, remote paths, sudo or not).
- Trusted mode (`nasl -X`), needed for unsigned plugins that use the network.
- The other scanners that receive plugins on deployment, with their remote paths.
- Tenable consoles: the address and API keys of Security Center and Vulnerability Management (keys stored in the keychain).
- AI generation: the Claude API key (stored in the keychain) and the model.
- Vulnerability database (NVD): an optional NVD API key for the CVE lookup (stored in the keychain).
- The working folder.

![NASLab — the settings window](docs/screenshot-settings.png)

## Keyboard shortcuts

| Shortcut | Action |
| --- | --- |
| ⌘N | New plugin |
| ⇧⌘N | New audit file |
| ⌘K | Add a check to the audit file |
| ⌘O | Import a file |
| ⌘R | Test the plugin against the target |
| ⌘. | Stop the running command |
| ⇧⌘D | Deploy to Nessus |
| ⇧⌘P | Publish to a console |
| ⌘⌫ | Move the plugin to the Trash |
| ⌘1 / ⌘2 / ⌘3 | Show the checks / the help / the outline |
| ⌘F | Find in the code |
| ⌘+ / ⌘- / ⌘0 | Zoom in / zoom out / actual size |
| ⇧⌘0 | Open the main window |
| ⌘, | Settings |

## macOS integration

- A menu bar icon opens the window, starts a new plugin, shows the About window and checks for updates. The app keeps running when its window is closed.
- The window remembers its size and position; the zoom (70 % to 200 %) is remembered and applies to the whole interface.
- Updates are delivered with Sparkle (**Check for Updates…**).

![NASLab — the About window](docs/screenshot-about.png)

## Install

Download `NASLab-x.y.z.zip` from the releases, unzip it and move `NASLab.app` to Applications. The app is signed but not notarized: the first time, right-click it and choose **Open**, or allow it in System Settings › Privacy & Security.

NASLab needs no special permission. To test and deploy it needs Nessus, either on this Mac or on a machine you can reach with `ssh` using a key.

## Build

Requires Xcode command line tools (Swift 5.9 or later).

```bash
./build.sh
```

The app is assembled in `build/NASLab.app`. The signing identity is read from a local `.identite` file (one line, the certificate name); without it the app is signed ad hoc.

`build/NASLab.app/Contents/MacOS/NASLab --check-templates` generates every kind of plugin and audit check, with ordinary and with hostile answers, and runs the checks on the result.

Demo mode shows invented plugins and never reads, runs or installs anything: `open build/NASLab.app --args -demoData YES` (add `-demoStage running|done|failed|deployed|fleet` to choose the state). `tools/screenshot.sh` retakes the screenshots of this page that way.

## Release

```bash
./release.sh 0.4.0
```

Sets the version, builds, zips, generates the Sparkle appcast, tags, pushes and creates the GitHub release.

## Known limits

- NASLab has been checked on its own screens and checks; the test and deploy commands have not yet been run against a real Nessus installation, so the default paths and `nasl` flags may need adjusting in Settings.
- The checks are static and deliberately simple: they catch structure and metadata mistakes, not every NASL error. `nasl` remains the judge.
- The generated plugins use functions and audit messages of the Nessus libraries (`http.inc`, `ssh_func.inc`, `smb_reg_query.inc`, `ver_compare`…) whose names can vary between Nessus versions. Their names, arguments and audit messages were compared with a public 2017 copy of the Nessus libraries, and they pass NASLab's own checks, but they have not been run by `nasl`.
- AI generation depends on an outside service and on your API key; its output is reviewed by the static checks only and may call functions that your Nessus version does not have. It has been checked in demo mode, not yet against the live API.
- Audit files: the checks know the tags and the most common Unix and Windows types, from Tenable's compliance reference; other platforms (network devices, databases, cloud) are edited and structure-checked but their fields are not verified. The generated checks have not been run in a compliance scan. NASLab does not download audits from tenable.com.
- Publishing to a console follows Tenable's API documentation but has not been run against a real Security Center or Vulnerability Management: the package format was checked with standard tools and the requests against a local stand-in server (`--console-selftest`) only, and the fields of the audit file request may need adjusting to your console version.
- The CVE lookup relies on the NVD configurations: version ranges are compared as dotted numbers, conditions on the platform (for example "only on Windows") are ignored, and Linux distributions that backport fixes keep an old upstream version, which the plugin then reports. It has been checked in demo mode, not yet against the live NVD.
- Plugins that sign in have not been run in a scan: the knowledge base names (`http/login`, `http/password`, `/tmp/http/auth/<port>`) come from public copies of `logins.nasl` and `http_login.nasl` and may differ in your Nessus version. They cannot be checked with **Test**, which runs `nasl` without the scan policy.
- Remote use needs key-based SSH; password prompts are not supported.
- Deployment is started by hand, one plugin at a time; all remote scanners share the same paths and sudo setting. Scanners managed by Tenable Security Center are better served by its own custom plugin upload.
- Rebuilding the plugin database restarts Nessus and interrupts running scans.
- NASLab is an independent tool, not affiliated with the publisher of Nessus.

## Project layout

| Path | Content |
| --- | --- |
| `Sources/Naslab/NaslabApp.swift` | App, menus, menu bar icon, updater |
| `Sources/Naslab/ContentView.swift` | Main window: sidebar, guide, output, checks and help panels |
| `Sources/Naslab/Sheets.swift` | New plugin assistant, deployment sheet, settings, About |
| `Sources/Naslab/CodeEditor.swift` | Editor: colours, line numbers, problem markers |
| `Sources/Naslab/Tokenizer.swift`, `Linter.swift` | NASL tokenizer and checks |
| `Sources/Naslab/Templates.swift`, `Help.swift` | Plugin generators and function reference |
| `Sources/Naslab/CVE.swift`, `CVEPane.swift` | CVE lookup in the NVD, vulnerability plugin generator, its pane in the new plugin assistant |
| `Sources/Naslab/AIGenerator.swift` | Plugin generation from a description with the Claude API, API key in the keychain |
| `Sources/Naslab/Audit.swift` | Audit files: parser, checks, outline, check generators, help |
| `Sources/Naslab/Console.swift`, `PublishSheet.swift` | Security Center package, console APIs, publish sheet |
| `Sources/Naslab/Engine.swift` | Test and deployment commands, local or over SSH |
| `Sources/Naslab/AppState.swift` | Working folder, editing, autosave |
| `Sources/Naslab/DemoData.swift` | Invented data for demo mode |
| `Resources/` | `Info.plist`, translations, icon |
| `tools/` | Icon drawing, screenshots, list of strings to translate |
