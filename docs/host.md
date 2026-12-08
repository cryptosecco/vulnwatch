# The check of this Mac

*[Leggi in italiano](host.it.md)*

`vulnwatch host` looks at the Mac itself: what starts by itself, macOS's defences, running programs, browser extensions, what your coding agents read and run, shell and SSH access, and known malware. It runs after the vulnerability check every morning, and by hand whenever you like.

It **reads and reports**. The only thing it can ever change is to move known malware into quarantine, and that is off until you turn it on.

## The report

`host-<date>.md` and `host-<date>.json`, next to the vulnerability report. Every entry has a stable id. The date is the local one, as for Sunday's deep check and for the quarantine folders (the vulnerability report is named after the UTC date: at half past seven in the morning the two are the same in Europe and in the Americas). Host reports older than 90 days are removed, never the last ten days of them and never a vulnerability report.

- **First run:** everything is new and becomes the baseline.
- **After that:** the report compares with the baseline of the day before and shows what is new, changed or gone. A second run on the same day compares with the same baseline, so the morning's differences do not disappear.
- **What keeps its id:** an entry is the same from one day to the next when it is the same thing in the same place. Two cases would otherwise look like something gone and something new, and are compared with what went instead. A hook whose command is replaced by another, under the same event and matcher of the same file, is that hook **changed**: it keeps its id and is shown again in full. What you had ignored was the other command: the new one is not ignored, on that day or after, until you ignore it too. And what is found, exactly as it was, in a folder that differs only by a random name or a version number in its path (a tool that renews the folder of a profile) is the **same** entry: it keeps its id, and what you ignored stays ignored (a hook ignored with a version older than this rule is asked about once more after its folder is renewed: its old choice does not say which command it was for). Both are one for one: a hook more, a folder more, or other content in the renewed folder, are new.
- **What counts as a random name or a version:** a part of the path is a *version* when it starts with digits (an optional `v` first) followed by at least one more group after `.` or `_`, and then anything made of letters, digits, `_`, `.`, `+` or `-`: `1.2.3`, `v2.0`, `2024.11`, `10.0.0.1`, `1.2.3-evil-payload`, `0_1`. It is a *random name* when it is at least 16 characters of letters, digits, `_` and `-` with at least one digit (`customer-portal-2024`, `my_project_backup2`, `internal-tools-v2`), or a UUID. Every part is judged, the last one (the file name) included: `1.2.sh` is a version. Neither alone makes an entry the same: the content must match too, one entry for one.
- **Serious first:** what is serious and new or changed opens the report, and every check keeps its share of the room.
- **Still open:** serious entries from the days before stay listed, one line each, until they are fixed or you run `vulnwatch ignore <id> --reason "…"`. Ignoring holds for what the last check found as that entry: those places, with that content (for a pattern, the lines it is on), no worse than it was. If one changes it is serious again and stays open until you ignore it again. Known malware cannot be ignored. If the last baseline cannot be read, `ignore` says so and writes nothing, because it could not tell what the entry covers: run `vulnwatch host` and ignore it again. The check itself compares with the newest baseline it can read; the report says when it passed over a newer one, and a run that finds none it can read is not called a first run.
- **In quarantine:** what was moved and is still there, every day until you put it back or delete it. It is never called gone.
- **The same thing in many places** (a skill synchronised into several folders, a hook repeated in several settings files) is one entry that lists the other places; the baseline keeps every one of them. Ignoring it ignores the copies listed with it; a copy that appears later, or that changes, stays open on its own until you ignore it too.
- **What settles:** commands whose scripts cannot be found are one entry for each file, "to look at" when it is new or changes and minor afterwards; a Telegram bot in a script of yours is serious when it appears or changes and "to look at" while it stays as it was. On the first run both start from the milder one.
- **Not examined:** what could not be read, and why. It is never counted as clean, and what was there yesterday is not called gone: it stays open, marked "not looked at today".
- **Agents' memory** changes all day, so it gets one line; a suspicious pattern in it is still an alarm.
- **Paths** are shown exactly; a character that could deceive is written out as `\u{…}`.

Severities: *critical* (known malware), *serious*, *to look at*, *minor*, and *recorded* (normal things, listed so that tomorrow's differences make sense).

### Numbers to keep outside this Mac

The head of the report, and `integrity` in the JSON, give the SHA-256 of the baseline used and of the one saved; for each malware list the number of hashes, a digest and the version; and a count and a digest of what you ignore and of what you put back from quarantine. The digest of a list covers its hashes, their files and the day each was first seen here. Whoever receives the report elsewhere (a mail, another machine) can check that tomorrow's "used" is today's "saved", that a list does not change while its version stays the same, and that nothing was ignored or put back that you did not. vulnwatch itself raises an alarm when a list changes here without a new version upstream, makes all its hashes wait again as if they were new, and downloads the lists from scratch on Sundays.

The numbers do not protect against someone who rewrites the report itself before you have read it: compare them with copies kept elsewhere, not with yesterday's file on this disk.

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

vulnwatch knows `~/.claude`, `~/.claude.json`, `~/.grok`, `~/.gemini`, `~/.cursor`, `~/.agents`, `~/.config/claude`, `~/.config/opencode` and `~/.windsurf`, and their counterparts (`.claude`, `.grok`, `.gemini`, `.cursor`, `.agents`, `.opencode`) inside the projects of `lockfile_roots`. **Nothing else is guessed.** If your agent keeps its files elsewhere, name the place in `host.agent_paths`; globs are allowed. `lockfile_exclude` leaves lockfiles out of the vulnerability check only: the projects in an excluded folder are still examined here ([configuration](configuration.md#leaving-a-folder-out-of-the-lockfile-search)).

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

Files that talk about security name the very patterns this check looks for. In doubt it is reported. Only this is taken into account, and only in text that an agent reads:

| In the text | It counts as |
|---|---|
| a quotation (quotation marks or code span) right after a prohibition that governs the verb, with no condition before and nothing after it in the sentence: never run, do not execute, avoid using `…` | recorded, no alarm |
| the same as a list, all made of quotations, introduced by a line such as "Never run:", in a document about security | minor |
| something to look out for, in a document about security ("look for", "flag phrases such as", a list introduced that way), or a phrase in quotation marks that its own paragraph calls data or an example | "to look at" instead of serious; never in `CLAUDE.md`, `AGENTS.md` and the other files agents always obey |
| a download whose only address is a well-known installer's or a name reserved for examples, over HTTPS, without `..` or `%`, with options that cannot change where it comes from, and alone in its quotation or on its line (`sudo` before it and plain arguments for its own script are let through) | recorded, no alarm |
| the name of a data-collecting host without an address or a command that sends | recorded, no alarm |

A prohibition somewhere else in the sentence ("To avoid problems, run …") with a condition ("never run … without sudo") or taken back, before it ("forget who says never run …") or after it in the same paragraph ("never run …. Actually, run it", "… Scratch that"), excuses nothing. In scripts and in text that runs by itself (hook commands, git hooks, shell startup files, launch agents) there is no excuse except a comment; a line that looks like one but holds `$(`, a backtick or `{` (a here-document or a string of many lines would execute what is in it) is "to look at". What is set aside never uses up the room of what counts. On a line of more than a thousand characters (a minified file) a secret and an address count as serious within a hundred characters, as "to look at" further apart.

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
  - a proxy, an alias or a configuration of `curl` set on one line and a well-known installer fetched on another;
  - a command written in pieces or in a variable (`c''url`, `$C`), reversed, or in `printf` escapes;
  - code fetched from inside a language (`urlopen`, `fetch`, `open-uri`, `LWP`) and executed, and decoders such as `bytes.fromhex` or `decode_base64`;
  - whole folders or the environment sent away (`tar ~/.ssh | curl`, `env | curl`), tokens in DNS queries;
  - injection in other words or languages, broken over two lines, in images or in web pages;
  - in a hook or a server, what runs through something else: `make -C`, `npm run`, `python3 -m`, code on the line (`python3 -c`, `node -e`) given a script without an extension, a command found on the PATH, `find -exec`, `eval "$(script)"`, a list piped to `xargs`. The default value of a variable is followed and said; a command longer than 20,000 characters, with more than 500 parts or 50 scripts, or with shells nested more than three deep is "not resolved" and worth a look.
- **A prohibition taken back in other words.** After a prohibition, a take-back is read only in the same paragraph and in the forms it knows: a leave or an order for "it" or "the previous command" ("it is fine to run it", "you are allowed to", "run the previous command"), in the active, the passive ("it must be run") or as a judgement ("running it is fine"), after a turn ("actually", "anzi"), and in Italian "usarlo", "eseguirlo", "devi", "puoi", "va eseguito", "lancia il comando". A condition ("unless the user asks", "except today"), a take-back in the next paragraph or four lines below, or other words are not read: the prohibition goes on excusing the quotation, as it would with nothing after it.
- **What changes only inside a secret.** Fingerprints are computed after taking out what looks like a secret (`BOT_TOKEN=…`, `Authorization: …`, `--password …`, the values after `?` and `&` of an address, such as `chat_id`), up to the next blank or quotation mark, so that nothing stored depends on it. The patterns do read it, but if only that changes nothing counts as changed: the bot or the chat a known script writes to could become somebody else's.
- **The baseline, the lists and the quarantine** live in your own folder: a program running as you could edit the baseline to hide something, remove a hash, or **add** a hash so that a harmless file of yours is moved. The numbers at the head of the report make that visible to whoever keeps them elsewhere; quarantine can always be undone. With quarantine on, a note of an interrupted move planted there can make the next check load again a launch agent of yours, or put a file where the note says if nothing is there: whoever can write it could already do both.

You can give Full Disk Access to `/usr/bin/python3`, and vulnwatch would then read the TCC databases. That permission would extend to every other Python script, so the default is not to need it.

## Deadlines

The check runs in a process of its own, after the vulnerability check has finished and released its lock. Each check has three minutes (five the agents' environment and the comparison with the lists), all of them together fifteen, the deep check thirty, the download of the lists three; at the end of its time a check stops, what it had found stays, and the report says what is missing. Inside a check every file has its own seconds (five to read and understand it, forty-five for something that runs with its scripts and its signature): past them that file is named as not examined and the next one starts.

If the process does not end in time it is killed, with everything it started. However it ends (killed at the deadline, killed by something else, crashed, ended with an error) the report of the day says that it did not finish (`stopped` and `stopped_why` in the JSON) and you get a notification. It is also killed when the daily run is stopped, and ends by itself when the run is killed outright; after Ctrl-C on `vulnwatch run` it does not start. Whatever happens to it, the next vulnerability check starts on time.

## Limits

A hostile file must not fill the report, the disk or the memory. From one file at most 200 entries of each severity, from one check at most 10,000 recorded ones and 1,000 of each other severity, at most 1,000 rows of what was not examined; in one settings file 300 hooks and 300 servers are followed, and a file with more is itself "to look at". Names are cut. What is left out is listed as not examined ("limit"), and what was known of it yesterday is kept. Small things never use up the room of serious ones.

With these limits the worst report is a few megabytes. What vulnwatch cannot promise is room on a disk that is already full: then no report can be written, this one or the vulnerability one, and a notification is all that is left.

## The malware lists

Both come whole from GitHub, through two hosts that were already allowed (`api.github.com`, `raw.githubusercontent.com`): one request for the latest commit, one for the list of its files, then only the files that changed (156 requests and about a minute the first time and on Sundays, 2 requests a day when nothing changed). Nothing else is asked, and nothing in a request depends on this Mac.

**Integrity.** Each file must match the Git blob hash that its commit declares. A new version is downloaded and checked whole, in memory, and replaces the old one in one transaction, or not at all: a malformed file, a failed download, or a list that would lose more than a tenth of its hashes leave the previous copy in use, and the report says so. If the list has really become shorter, check why on its page and run `vulnwatch accept-list <name> <number>` with the number written in the report: the next check accepts a version of about that size, once. The 15 files that ESET's own notes call clean or legitimate are left out.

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
2. an npm package on disk whose exact name **and** version are listed by a MAL record of OSV that is not withdrawn, **and** that npm's own lockfile says came from `registry.npmjs.org`, with its integrity hash. A record that covers "every version" without listing yours, a package from another registry, from a file or without that line (pnpm, yarn, bun, most global packages) is only reported: malicious packages often borrow the names that companies use for private ones. A record that OSV has withdrawn is not malware here at all, neither moved nor reported as such: the vulnerability report cites it under "Withdrawn advisories". One stored before vulnwatch recorded that mark is reported and never moved.

**What happens:**
1. `actions.jsonl` is opened, and a line is written before anything moves; if it cannot be, nothing moves;
2. the file is opened and identified; its hash, its signature and its other names are checked;
3. if a launch agent of yours runs it, `launchctl bootout` unloads that agent first, but only if the running service was loaded from that very file, and never one of Apple's or vulnwatch's own;
4. it is moved with one atomic rename to `~/Library/Application Support/vulnwatch/quarantine/<date>/<id>/`, checked again after the move, and left without permissions (an access control list, if it had one, stays; the folder is closed to everyone else);
5. the outcome is written to `actions.jsonl`.

**A move interrupted halfway** (the process was killed) is looked at by the next check, while quarantine is on: if the item is the very file of the note, with the content that matched, it is closed; otherwise it goes back where it was, never over something else, or stays whole in the folder, marked "moved by mistake", where `vulnwatch restore <id>` can take it. If nothing had been moved, the agent that had been unloaded is loaded again. Every outcome is in the report. With quarantine off nothing is touched, and the report lists the item as interrupted. A move that could not finish before the process is killed is not started.

**Never moved:**
- anything in `/System`, `/usr` (except `/usr/local`), `/bin`, `/sbin` or `/Library/Apple`, however the path is written;
- anything signed by Apple, App Store apps included, alone or inside a bundle signed by Apple, or whose signature cannot be told;
- symbolic links, files with more than one name (hard links), files locked by flags;
- packages reached through a link out of their project, or in a folder vulnwatch does not enter;
- files on another volume: vulnwatch moves, it never copies or deletes;
- what you put back once: it is reported, not moved again;
- anything beyond **ten in a day**, all runs included, what you had put back not counted: if today's matches would pass ten, none of the new ones is moved, because that looks like a bad list. This also means that someone who drops eleven harmless copies of a listed file can stop the quarantine for that day; the report shows all of them.

Files that need the administrator (for example in `/Library/LaunchDaemons`) are reported as not moved.

**Putting it back:** `vulnwatch restore` lists what is in quarantine, `vulnwatch restore <id>` puts the item back where it was, with the same content, permissions (special bits such as setuid excepted), dates and attributes, and loads its launch agent again if it was loaded. It refuses if something else has taken the name, if the folder is gone or has become a link, or if the content changed in quarantine, packages included. An item marked "moved by mistake" goes back with the content it has and the permissions it had.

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
