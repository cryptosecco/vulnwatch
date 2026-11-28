# The check of this Mac

`vulnwatch host` looks at the Mac itself: what starts by itself, macOS's defences, running programs, browser extensions, what your coding agents read and run, shell and SSH access, and known malware. It runs after the vulnerability check every morning, and by hand whenever you like.

It **reads and reports**. The only thing it can ever change is to move known malware into quarantine, and that is off until you turn it on.

## The report

`host-<date>.md` and `host-<date>.json`, next to the vulnerability report. Every entry has a stable id.

- **First run:** everything is new and becomes the baseline.
- **After that:** the report compares with the baseline of the day before and shows what is new, changed or gone. A second run on the same day compares with the same baseline, so the morning's differences do not disappear.
- **Still open:** serious entries from the days before stay listed, one line each, until they are fixed or you run `vulnwatch ignore <id> --reason "…"`. An ignored entry comes back if it changes. Known malware cannot be ignored.
- **Agents' memory** changes all day, so it gets one line; a suspicious pattern in it is still an alarm.
- **Not examined:** what could not be read, and why. It is never counted as clean, and what was there yesterday is not called gone.

Severities: *critical* (known malware), *serious*, *to look at*, *minor*, and *recorded* (normal things, listed so that tomorrow's differences make sense).

## What it checks

| Check | What it looks at |
|---|---|
| What starts by itself | LaunchAgents and LaunchDaemons, background items, items inside apps, cron, configuration profiles, system and kernel extensions, plug-ins that load into other programs, login hooks |
| macOS defences | SIP, Gatekeeper, XProtect and its updates, FileVault, firewall |
| Programs, ports and connections | programs that are not signed or ad hoc signed, or run from temporary, shared, Downloads or hidden folders; listening ports; connections that are out of the ordinary |
| Browser extensions and privacy | extensions of Chromium browsers (found by their shape, so new ones count), Firefox and Safari: broad permissions, not from the store, sideloaded, forced by policy; programs attached to browsers; apps that can ask for camera or microphone |
| Agents' environment | instruction files (`CLAUDE.md`, `AGENTS.md` and similar), skills, hooks and the scripts they run, MCP servers, risky settings, plugins, git hooks and git configuration in your project folders, editor tasks that start by themselves |
| Shell and access | shell startup files, SSH keys that may log in, commands in the SSH configuration, sudo rules, commands in `/usr/local/bin`, `/opt/homebrew/bin` and your own bin folders |
| Known malware | SHA-256 of everything above that runs, plus executables in temporary folders, against public lists; npm packages against OSV's malicious records |
| Sunday's deep check | SHA-256 of every executable on the PATH and the full signature of every app; a file that changes content in place is reported |

Folders of agents that vulnwatch does not know by itself go into `host.agent_paths` (see [configuration.md](configuration.md)).

## Patterns and context

Files that talk about security name the very patterns this check looks for. In text that an agent reads, a pattern that is quoted or stands in a list of things to avoid, inside a document about security, is recorded without an alarm. In text that runs by itself (hook commands, git hooks, shell startup files, launch agents) there is no such excuse, except for comments. Invisible characters are always reported.

A pattern is a clue, not a proof. That is why patterns never lead to quarantine.

## What it never does

- It never sends anything about this Mac anywhere. It downloads the same public lists for everyone, before reading anything, and compares them locally.
- It never opens credential files: `.env`, private keys, tokens and similar are counted and listed with their permissions.
- It never copies file content, command lines, environment values, headers or URLs with their path into a report, a log or its state. A finding is a file, a line number and the kind of pattern.
- Names that come from what it examines are untrusted text: they are marked and made inert.
- It never enters Documents, Desktop, Downloads, iCloud Drive, Photos, Mail, Messages, other apps' containers, external disks or your `protected_dirs`.

## What it cannot see

Every report repeats this list, because silence about these is not good news.

- **Without Full Disk Access:**
  - which apps may record the screen, read the keyboard, control the Mac or use the microphone and camera (the TCC databases); vulnwatch only lists the apps that declare they may ask for camera or microphone;
  - the Login Items database; the background items that launchd knows are listed instead.
- **Without root:** device-level configuration profiles, other users' cron and at jobs, `sudoers`, ports and connections of other users' programs, memory of any program.
- **By choice:** the folders listed above, agents' transcripts and plugin catalogues, command lines of running programs.
- **By nature:** malware that is not in the lists or differs by one byte; code that lives only in memory, rootkits, firmware; injection in words, languages or places the patterns do not cover (images, web pages, files an agent opens on its own). It is not an antivirus.
- **The baseline** lives in your own folder: a program running as you could edit it.

You can give Full Disk Access to `/usr/bin/python3`, and vulnwatch would then read the TCC databases. That permission would extend to every other Python script, so the default is not to need it.

## The malware lists

Both come whole from GitHub, through two hosts that were already allowed (`api.github.com`, `raw.githubusercontent.com`): one request for the latest commit, one for the list of its files, then only the files that changed (156 requests and about a minute the first time, 2 requests a day when nothing changed). Nothing else is asked, and nothing in a request depends on this Mac.

**Integrity.** Each file must match the Git blob hash that its commit declares. A malformed file is refused whole, and the previous copy stays. A list that loses more than half of its files at once is refused. The report shows the version and the date of each list.

| List | Licence | Size (Nov 2026) | Use |
|---|---|---|---|
| [ESET malware-ioc](https://github.com/eset/malware-ioc), every `samples.sha256` | BSD-2-Clause | 151 files, 400 kB, 6,156 hashes | Declared as "hexadecimal digests of malware samples", one per line: a match is **certain** and can be quarantined |
| [signature-base](https://github.com/Neo23x0/signature-base) `hash-iocs.txt`, SHA-256 entries only | Detection Rule License 1.1 | 470 kB, 1,177 distinct hashes | Good coverage, but it also holds attack tools with legitimate uses: a match is **only reported**, with its note and source as the licence asks |

**Considered and left out:**

| List | Why not |
|---|---|
| abuse.ch MalwareBazaar, ThreatFox, URLhaus | the largest, but since 21 October 2026 every export needs a personal key and an account (the old URLs answer 410) |
| romainmarcoux/malicious-hash | republishes abuse.ch and OTX data around that key; a single maintainer, hourly automatic commits, mixed sources with harmless files: too weak to move a file |
| Objective-See `malware.json` | the most relevant for a Mac (152 hashes), but no licence is stated for it |
| ClamAV databases | answer 403 to anything but ClamAV's own updater |
| VirusShare, Hybrid Analysis | the public lists are gone from their addresses (404, redirect); the rest asks for an account |
| MalShare daily list, Botvrij, Threatview | from one to a few dozen hashes, no clear licence |
| stalkerware-indicators | Android apps, no licence declared |
| Cisco Talos IOCs, Volexity, Unit 42, Sophos | reports in many formats where a hash may be a legitimate tool; some without a licence |
| Datadog indicators of compromise | Apache-2.0 and close to npm attacks, but three file hashes in all; its packages are already in OSV |
| MD5 and SHA-1 entries of the chosen lists | collisions can be built, so they cannot accuse a file |

## Quarantine

Off by default. To turn it on, set `"host": {"quarantine": true}` in `config/config.json` and reinstall. `vulnwatch restore` always works, on or off.

**Only two cases are certain:**
1. a file whose SHA-256 is in a list of malware samples;
2. an npm package on disk whose exact name **and** version are listed by a MAL record of OSV that is not withdrawn. A record that covers "every version" without listing yours is only reported.

**What happens:**
1. the file is opened and identified; its hash, its signature and its other names are checked;
2. if a launch agent of yours runs it, `launchctl bootout` unloads that agent first;
3. it is moved with one atomic rename to `~/Library/Application Support/vulnwatch/quarantine/<date>/<id>/`, checked again after the move, and left without permissions;
4. everything is written to `actions.jsonl`.

**Never moved:**
- anything in `/System`, `/usr` (except `/usr/local`), `/bin`, `/sbin` or `/Library/Apple`;
- anything signed by Apple, alone or inside a bundle signed by Apple, or whose signature cannot be told;
- symbolic links, files with more than one name (hard links), files locked by flags;
- files on another volume: vulnwatch moves, it never copies or deletes;
- what you put back once: it is reported, not moved again;
- everything, when more than 10 files match in one run: that looks like a bad list, and the decision is yours.

Files that need the administrator (for example in `/Library/LaunchDaemons`) are reported as not moved.

**Putting it back:** `vulnwatch restore` lists what is in quarantine, `vulnwatch restore <id>` puts the item back where it was, with the same content, permissions, dates and attributes, and loads its launch agent again if it was loaded. It refuses if something else has taken the name, if the folder is gone or has become a link, or if the content changed in quarantine.

**Malicious npm packages.** What moves is the package's own folder: `<prefix>/lib/node_modules/<name>` for a global package, and every copy under the project's `node_modules` (nested ones and pnpm's store folder included). What stays to you:
- its name in `package.json` and in the lockfile: until you remove it, the next install brings it back;
- the links in `node_modules/.bin` or in the global `bin` folder, which now point to nothing;
- the packages that depend on it, which stop working, and the dependencies it brought along;
- the package manager's cache;
- **whatever it already did**: an install script may have run. Treat the secrets it could read as stolen and replace them, and read the rest of the report for anything new that starts by itself.

Python packages are reported, not moved: their files are spread over shared folders, and moving them would break others. Remove them with the tool that installed them.

## Cost

A normal check is expected to take from one to a few minutes, depending on how many skills and projects there are. The Sunday check reads every executable on the PATH and every app, and gives up on the remaining apps after 30 minutes (the report says so); the normal report is written first. The first time quarantine is on, the OSV exports are downloaded once more (about 250 MB), because records archived by older versions do not say whether they were withdrawn.
