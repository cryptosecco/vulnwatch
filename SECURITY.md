# Security

vulnwatch reads hostile data every day (vulnerability feeds whose text anyone can influence, and the files it examines on your Mac), can upgrade software and can move known malware into quarantine. This page says what it defends against and the rules the code keeps.

## Reporting a vulnerability

Please report it privately through GitHub: **Security → Report a vulnerability** on this repository (a private security advisory). Do not open a public issue for a vulnerability. Include the version (`vulnwatch status` shows the installed commit), what you did, and what happened.

## Threat model

**In scope:**
- **Hostile feed content.** Advisory text, titles and version fields may contain shell metacharacters, Markdown or links, escape sequences, invisible Unicode, absurd version ranges or prompt-injection attempts.
- **Poisoned or malicious packages.** An upgrade may come from a hijacked maintainer account, a typosquat, a new install script or new dependencies, or a release that is too fresh to have been noticed.
- **A source that is down, slow or lying.** Missing data must never look like "you are safe".
- **Local tampering by non-root code.** Something running as you may try to change what the daily job does.
- **Privacy.** The sources must not learn what you run.
- **Hostile files on the Mac.** What `vulnwatch host` examines may be malformed, huge, a link, a pipe, named to break a report or a terminal, written to inject an agent that reads the report, or swapped while it is being checked.

**Out of scope:**
- An attacker who already has root on your Mac.
- A compromised Apple toolchain (`/usr/bin/python3`, `git`).
- The correctness of upstream advisories and hash lists themselves (quarantine has its own limits, below).
- Malware that can lie to macOS's own tools, and anything listed under "What it cannot see" in [docs/host.md](docs/host.md).
- Someone editing the baseline, the hash lists or the quarantine folder while running as you: they are in your own folder. They could hide a change, remove a hash, or add one to have a harmless file moved. The report's head carries the numbers (`integrity`: baseline, lists, what is ignored, what was put back) that let whoever receives it elsewhere notice.

## Invariants

These hold for every code path and are covered by tests (`tests/test_acceptance.py` exercises them end to end).

1. **I1. Nothing of yours reaches the sources.**
   - Requests to cve.now, CISA, the CVE list, OSV and the malware hash lists never depend on your inventory or on what the check of this Mac finds.
   - Sync functions do not even receive it.
   - Every listed entry is fetched the same way, whether or not it concerns you.
   - Matching is local.
2. **I2. Commands come only from fixed templates.**
   - No command is ever built from advisory text.
   - No shell is used.
   - Package names and versions are validated against strict patterns before they reach an argv list.
   - External text in reports is made inert (defanged links, no Markdown links, control characters stripped, marked "[untrusted text]").
3. **I3. Fail closed.**
   - An unknown check result counts as a failure.
   - A missing source turns the automatic lane off for the day.
   - A run with no data says **NO DATA**, never "all clear".
4. **I4. Install exactly what was audited.**
   - The audit picks one exact version.
   - The upgrade installs that version, from the fixed registry, with a 48-hour cooldown that also covers npm's dependency tree (`--before`).
   - The audit is repeated right before applying, so it cannot go stale between check and use.
5. **I5. No root at runtime.**
   - Only `install.sh` uses root, to place root-owned, read-only code and configuration.
   - The daily job, `vulnwatch apply`, `vulnwatch host` and `vulnwatch restore` run as you; quarantine and restore refuse to run as root.
6. **I6. Everything is logged.**
   - Every change goes to `~/Library/Logs/vulnwatch/actions.jsonl`, with before/after versions, the audit and a rollback hint.
   - Every HTTP request vulnwatch makes, in `run` and in `apply`, goes to `requests-<date>.log`.
   - The tools it starts (`brew`, `npm`, Google's updater) make their own requests, which are not in that log.
7. **I7. The check of this Mac reads, and reports only codes.**
   - The text of files with the name of a credential is never read; file content, command lines, environment values and headers never reach a report, a log or the state.
   - Regular files only, with size caps, without following a link at the last step, never in the folders that make macOS ask for permission, whatever spelling leads to them.
   - Each file is judged on its own, in its own time and with its own share of the report: a broken, slow or endless one does not hide the others. What could not be read is listed as not examined; it is never clean and never "gone", and what was open stays open.
   - Text that describes an attack lowers nothing in what runs or in the files agents always obey; elsewhere only a prohibition that governs the verb, right before a quotation, excuses it. In doubt it is reported.
   - Names and paths found on the Mac are untrusted text, marked in the report, in Markdown and in JSON; paths are exact, with deceiving characters written out.
8. **I8. Quarantine moves only what is certain, and can always be undone.**
   - Off unless the owner turns it on, and never in `--dev`.
   - Only a SHA-256 that has been in a list of malware samples for the cooldown and is not a Windows program, or an exact npm name and version in a MAL record that is not withdrawn and that npm's lockfile places on the public registry. Never a heuristic; in doubt, a report.
   - Never a system folder, never anything Apple signed (App Store included) or whose signature cannot be told, never a link or a file with several names, never more than ten in a day over all the runs.
   - Nothing moves unless it can be written to `actions.jsonl` first. One atomic rename that cannot overwrite; what was moved is checked again by its descriptor and put back if it is not what matched. No copy, no deletion.
   - A move interrupted halfway is closed only if the item is the very file of its note, with the content that matched; every outcome is in the report, which lists what is in quarantine and never calls it gone. A move that could not finish before the process is killed is not started.
   - `launchctl` gets a label only if it matches a strict pattern and the running service was loaded from that very file; never Apple's labels or vulnwatch's own.
9. **I9. The check of this Mac never costs a vulnerability check.**
   - It runs after it, in a process of its own with a lock of its own.
   - Every check has a deadline; the process is killed at its own, with everything it started, and when the daily run ends before it.
   - However it ends, the report of the day says when it did not finish; neither that nor a failed notification changes the outcome of the daily run.
   - What it writes is bounded (entries per file and per check, 90 days of reports, 14 baselines), so it does not fill the disk. On a disk that something else has filled neither report can be written.

## Audit checks before an upgrade

- **npm:**
  - same maintainers;
  - publisher is a maintainer, or is the same npm trusted publisher with provenance;
  - no new or changed install scripts;
  - no new dependencies;
  - provenance not dropped;
  - `engines` compatible with the Node that runs it;
  - not reported as malicious (a record its source has withdrawn does not count; one that does not say whether it was withdrawn does);
  - not deprecated;
  - same major version;
  - 48-hour cooldown.
- **Homebrew:**
  - the dry run must touch only the target;
  - a brew warning about untrusted taps is reported, not hidden; it blocks the upgrade only when the target comes from one of those taps;
  - `post_install` and caveats are reviewed;
  - a bottle exists for your architecture;
  - cooldown from the formula's commit history;
  - no running service or process still uses the old keg.

## Malware hash lists

- Downloaded whole from two GitHub repositories; each file must match the Git blob hash of its commit.
- A new version is checked whole before it replaces the old one, in one transaction: a malformed file, a failed download or a loss of more than a tenth of the hashes leave the previous copy in use, and nothing that matched yesterday is called gone.
- A list that has really become shorter is accepted by the owner, with the number written in the report (`vulnwatch accept-list`), once.
- A list that changes here without a new version upstream, the day its hashes were first seen included, raises an alarm and starts the wait of all its hashes again; on Sundays the lists are downloaded from scratch.
- A compromised list could name a harmless file. New hashes wait for the cooldown, quarantine is reversible, capped, and never touches what Apple signed; indicators from the second list are reported only.

## Tamper check

Before every run, host check, restore and apply, `vulnwatch selfcheck` verifies the installed copy:
- every file is owned by root and is not writable by others;
- there are no symlinks and no bytecode;
- every file's hash matches the manifest written at install time.

A mismatch stops the job before any network request and sends a notification.

## Supply chain of this repository

- Zero dependencies: only Python's standard library.
- CI actions are pinned by commit SHA and run with read-only permissions.
- `install.sh` installs a single reviewed commit with `git archive`. Untracked or ignored files never reach the installed copy, except your local `config/config.json`, whose hash is printed at install time.
