# The check of this Mac

*[Leggi in italiano](host.it.md)*

`vulnwatch host` looks at the Mac itself: what starts by itself, macOS's defences, running programs, browser extensions, what your coding agents read and run, shell and SSH access, and known malware. It runs after the vulnerability check every morning, and by hand whenever you like.

It **reads and reports**. The only thing it can ever change is to move known malware into quarantine, and that is off until you turn it on.

## The report

`host-<date>.md` and `host-<date>.json`, next to the vulnerability report. Every entry has a stable id.

- **First run:** everything is new and becomes the baseline.
- **After that:** the report compares with the baseline of the day before and shows what is new, changed or gone. A second run on the same day compares with the same baseline, so the morning's differences do not disappear.
- **Serious first:** what is serious and new or changed opens the report, and every check keeps its share of the room.
- **Still open:** serious entries from the days before stay listed, one line each, until they are fixed or you run `vulnwatch ignore <id> --reason "…"`. An ignored entry comes back if it changes. Known malware cannot be ignored.
- **Not examined:** what could not be read, and why. It is never counted as clean, and what was there yesterday is not called gone: it stays open, marked "not looked at today".
- **Agents' memory** changes all day, so it gets one line; a suspicious pattern in it is still an alarm.
- **Paths** are shown exactly; a character that could deceive is written out as `\u{…}`.

Severities: *critical* (known malware), *serious*, *to look at*, *minor*, and *recorded* (normal things, listed so that tomorrow's differences make sense).

### Numbers to keep outside this Mac

The head of the report, and `integrity` in the JSON, give the SHA-256 of the baseline used and of the one saved, and for each malware list the number of hashes, a digest and the version. Whoever receives the report elsewhere (a mail, another machine) can check that tomorrow's "used" is today's "saved", and that a list does not change while its version stays the same. vulnwatch itself raises an alarm when a list changes here without a new version upstream, and downloads the lists again from scratch on Sundays.

## What it checks

| Check | What it looks at |
|---|---|
| What starts by itself | LaunchAgents and LaunchDaemons, background items, items inside apps, cron, configuration profiles, system and kernel extensions, plug-ins that load into other programs, login hooks; the scripts and programs that launchd and cron start are read and kept in the baseline |
| macOS defences | SIP, Gatekeeper, XProtect and its updates, FileVault, firewall |
| Programs, ports and connections | programs that are not signed or ad hoc signed, or run from temporary, shared, Downloads, hidden or unreadable folders; listening ports; connections that are out of the ordinary |
| Browser extensions and privacy | extensions of Chromium browsers (found by their shape, so new ones count), Firefox and Safari: broad permissions, not from the store, sideloaded, forced by policy; programs attached to browsers; apps that can ask for camera or microphone |
| Agents' environment | instruction files (`CLAUDE.md`, `AGENTS.md` and similar, however they are capitalised), skills and plugins whole (build folders included), hooks and the scripts they run, MCP servers, risky settings, git hooks and git configuration in your project folders (included files, submodules and worktrees too), editor tasks that start by themselves |
| Shell and access | shell startup files and the files they read, SSH keys that may log in, commands in the SSH configuration and in what it includes, sudo rules, commands in `/usr/local/bin`, `/opt/homebrew/bin` and your own bin folders |
| Known malware | SHA-256 of everything above that runs, plus executables in temporary folders, against public lists; npm packages against OSV's malicious records |
| Sunday's deep check | SHA-256 of every executable on the PATH and the full signature of every app; a file that changes content in place is reported |

### Where your agents are

vulnwatch knows `~/.claude`, `~/.claude.json`, `~/.grok`, `~/.gemini`, `~/.cursor`, `~/.agents`, `~/.config/claude`, `~/.config/opencode` and `~/.windsurf`, and their counterparts (`.claude`, `.grok`, `.gemini`, `.cursor`, `.agents`, `.opencode`) inside the projects of `lockfile_roots`. **Nothing else is guessed.** If your agent keeps its files elsewhere, name the place in `host.agent_paths`; globs are allowed.

| A path that is… | What is examined |
|---|---|
| a folder | the instruction files, settings, `commands`, `agents`, `rules`, `prompts`, `memory`, `skills`, `hooks`, `tools`, `scripts` and plugins inside it, as in `~/.claude`; any `.json` or `.toml` at its top, for hooks and MCP servers; scripts at its top; the known agent folders inside it |
| a `.md` or `.txt` file | read as instructions |
| a `.json` or `.toml` file | read as settings |
| another file | read as a script that runs by itself |

Folders deeper than that are not followed: give each its own path.

```json
"host": {"agent_paths": ["~/.my-agent", "~/work/my-agents/*", "~/Code/*/.my-agent", "~/work/agent-hooks"]}
```

## Patterns and context

Files that talk about security name the very patterns this check looks for. In text that an agent reads, a pattern in quotation marks or in a code span is recorded without an alarm when the same sentence forbids it or says to look out for it, and counts as minor when it stands in a list introduced that way inside a document about security. An order is never excused by the words around it. In scripts and in text that runs by itself (hook commands, git hooks, shell startup files, launch agents) there is no excuse except a comment.

Invisible characters are reported too: hidden tags, variation selectors and changes of direction as serious, isolated zero-width characters as minor (sixteen close together are a message, and serious). Emoji, right-to-left text and the scripts that need them are let through.

A pattern is a clue, not a proof. That is why patterns never lead to quarantine.

## What it never does

- It never sends anything about this Mac anywhere. It downloads the same public lists for everyone, in a process of its own that has read nothing yet, and compares them locally.
- It never reads the text of files with the name of a credential: `.env`, private keys, tokens and similar are counted and listed with their permissions. Two exceptions, both without showing anything: an executable with such a name is hashed like any program, and a credential kept under a name vulnwatch does not know is treated like any other file.
- It never copies file content, command lines, environment values, headers or URLs with their path into a report, a log or its state. A finding is a file, a line number and the kind of pattern. What is shown are names: files, labels, extensions, servers, the program of a command and the host of a server.
- It never enters Documents, Desktop, Downloads, iCloud Drive, Photos, Mail, Messages, other apps' containers, external disks or your `protected_dirs`, however their path is written. A program that starts from one of them is "to look at", because nothing else is known about it.

## What it cannot see

Every report repeats the main points, because silence about these is not good news.

- **Without Full Disk Access:**
  - which apps may record the screen, read the keyboard, control the Mac or use the microphone and camera (the TCC databases); vulnwatch only lists the apps that declare they may ask for camera or microphone;
  - the Login Items database; the background items that launchd knows are listed instead.
- **Without root:** device-level configuration profiles, other users' cron and at jobs, `sudoers`, ports and connections of other users' programs, memory of any program.
- **By choice:** the folders listed above; agents' transcripts and plugin catalogues; command lines of running programs; in projects, hidden folders, dependency and build folders, and anything deeper than `lockfile_max_depth`; inside skills and plugins, dependency folders (`node_modules`, `.venv`), of which only names and sizes are compared.
- **Malware** that is not in the lists or differs by one byte; code that lives only in memory, rootkits, firmware. It is not an antivirus.
- **Disguises the patterns do not follow.** Known ones, left out because a wider net would catch ordinary commands:
  - a download saved to a file and run later (`curl -o f; sh f`), passed through another program (`| tee`, `| gunzip`, `| xargs`, `| command sh`) or split over two lines with a backslash;
  - a command written in pieces or in a variable (`c''url`, `$C`), reversed, or in `printf` escapes;
  - code fetched from inside a language (`urlopen`, `fetch`, `open-uri`, `LWP`) and executed, and decoders such as `bytes.fromhex` or `decode_base64`;
  - whole folders or the environment sent away (`tar ~/.ssh | curl`, `env | curl`), tokens in DNS queries;
  - injection in other words or languages, broken over two lines, in images or in web pages.
- **The baseline, the lists and the quarantine** live in your own folder: a program running as you could edit the baseline to hide something, remove a hash, or **add** a hash so that a harmless file of yours is moved. The numbers at the head of the report make that visible to whoever keeps them elsewhere; quarantine can always be undone.

You can give Full Disk Access to `/usr/bin/python3`, and vulnwatch would then read the TCC databases. That permission would extend to every other Python script, so the default is not to need it.

## Deadlines

The check runs in a process of its own, after the vulnerability check has finished and released its lock. Each check has three minutes (five the agents' environment and the comparison with the lists), all of them together fifteen, the deep check thirty, the download of the lists three; at the end of its time a check stops, what it had found stays, and the report says what is missing. If the process does not end by itself it is killed, with everything it started, and the report says so. Whatever happens to it, the next vulnerability check starts on time.

## The malware lists

Both come whole from GitHub, through two hosts that were already allowed (`api.github.com`, `raw.githubusercontent.com`): one request for the latest commit, one for the list of its files, then only the files that changed (156 requests and about a minute the first time and on Sundays, 2 requests a day when nothing changed). Nothing else is asked, and nothing in a request depends on this Mac.

**Integrity.** Each file must match the Git blob hash that its commit declares. A new version is downloaded and checked whole, in memory, and replaces the old one in one transaction, or not at all: a malformed file, a failed download, or a list that would lose more than a tenth of its hashes leave the previous copy in use, and the report says so. The 15 files that ESET's own notes call clean or legitimate are left out.

| List | Licence | Size (Nov 2026) | Use |
|---|---|---|---|
| [ESET malware-ioc](https://github.com/eset/malware-ioc), every `samples.sha256` | BSD-2-Clause | 151 files, 400 kB, 6,156 hashes (6,141 used) | Malware samples, and some abused tools. A match can be **certain** (see quarantine) |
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

Off by default. To turn it on, set `"host": {"quarantine": true}` in `config/config.json` and reinstall. `vulnwatch restore` always works, on or off. When in doubt, vulnwatch reports and does not move.

**Only two cases are certain:**
1. a file whose SHA-256 has been in the ESET list on this Mac for at least `cooldown_hours` (48), and that is not a Windows program (which would do nothing here). The wait also covers the first two days after the lists are first downloaded;
2. an npm package on disk whose exact name **and** version are listed by a MAL record of OSV that is not withdrawn, **and** that npm's own lockfile says came from `registry.npmjs.org`, with its integrity hash. A record that covers "every version" without listing yours, a package from another registry, from a file or without that line (pnpm, yarn, bun, most global packages) is only reported: malicious packages often borrow the names that companies use for private ones.

**What happens:**
1. `actions.jsonl` is opened, and a line is written before anything moves; if it cannot be, nothing moves;
2. the file is opened and identified; its hash, its signature and its other names are checked;
3. if a launch agent of yours runs it, `launchctl bootout` unloads that agent first, but only if the running service was loaded from that very file, and never one of Apple's or vulnwatch's own;
4. it is moved with one atomic rename to `~/Library/Application Support/vulnwatch/quarantine/<date>/<id>/`, checked again after the move, and left without permissions (an access control list, if it had one, stays; the folder is closed to everyone else);
5. the outcome is written to `actions.jsonl`. A move interrupted halfway is completed or undone by the next check.

**Never moved:**
- anything in `/System`, `/usr` (except `/usr/local`), `/bin`, `/sbin` or `/Library/Apple`, however the path is written;
- anything signed by Apple, App Store apps included, alone or inside a bundle signed by Apple, or whose signature cannot be told;
- symbolic links, files with more than one name (hard links), files locked by flags;
- packages reached through a link out of their project, or in a folder vulnwatch does not enter;
- files on another volume: vulnwatch moves, it never copies or deletes;
- what you put back once: it is reported, not moved again;
- anything beyond **ten in a day**, all runs included: if today's matches would pass ten, none of the new ones is moved, because that looks like a bad list. This also means that someone who drops eleven harmless copies of a listed file can stop the quarantine for that day; the report shows all of them.

Files that need the administrator (for example in `/Library/LaunchDaemons`) are reported as not moved.

**Putting it back:** `vulnwatch restore` lists what is in quarantine, `vulnwatch restore <id>` puts the item back where it was, with the same content, permissions (special bits such as setuid excepted), dates and attributes, and loads its launch agent again if it was loaded. It refuses if something else has taken the name, if the folder is gone or has become a link, or if the content changed in quarantine, packages included.

**Uninstalling:** `--uninstall --purge` refuses while something is in quarantine. `--uninstall` alone keeps the files there but removes the `restore` command: put them back first, or reinstall later. Without vulnwatch, each item is `quarantine/<date>/<id>/item`, and `meta.json` next to it holds its original path and permissions.

**Malicious npm packages.** What moves is the package's own folder inside `node_modules`, with the dependencies nested **inside** it. What stays to you:
- its name in `package.json` and in the lockfile: until you remove it, the next install brings it back;
- the links in `node_modules/.bin`, which now point to nothing;
- the packages that depend on it, which stop working, and the dependencies it brought along at the top of `node_modules`;
- the package manager's cache;
- **whatever it already did**: an install script may have run. Treat the secrets it could read as stolen and replace them, and read the rest of the report for anything new that starts by itself.

Python packages are reported, not moved: their files are spread over shared folders, and moving them would break others. Remove them with the tool that installed them.

## Cost

A normal check is expected to take from one to a few minutes, depending on how many skills and projects there are. The Sunday check reads every executable on the PATH and every app; the normal report is written first. The first time quarantine is on, the OSV exports are downloaded once more (about 250 MB), because records archived by older versions do not say whether they were withdrawn.
