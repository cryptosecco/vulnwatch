# Configuration

`./setup.sh` writes `config/config.json` for you. Edit it when you want to change something, then reinstall with `sudo ./install.sh "$(git rev-parse HEAD)"`: the installed copy is root-owned, so changes in your clone take effect only when you reinstall. The file is git-ignored, so your repo stays clean.

The loader is strict. An unknown key, a missing key or a wrong type stops the job with a clear message (`vulnwatch status` and the notification show it). Paths may start with `~`. Every key is required except `language` and `host`.

## What you are likely to change

| Key | Type | Default | Meaning |
|---|---|---|---|
| `user` | string | your username | The only account allowed to run the job. |
| `language` | `"en"` or `"it"` | `"en"` | Language of reports, notifications and messages. |
| `auto_apply` | bool | `false` | `false` = shadow mode, which reports and never applies. `true` = applies green audits for homebrew/core formulae and npm globals. |
| `hold` | list of names | `[]` | Package or formula names that are never applied automatically, even with a green audit. |
| `lockfile_roots` | list of paths | detected | Folders searched for project lockfiles. |
| `lockfile_max_depth` | int | `4` | How many folder levels below each root are searched. |
| `protected_dirs` | list of paths | Documents, Desktop, Downloads, iCloud Drive, this repo's test fixtures | Never entered while searching, even when they sit under a root. This keeps macOS from asking for permission and keeps iCloud from downloading files. |
| `venv_roots` | list of paths | same as `lockfile_roots` | Where Python virtual environments are checked after an upgrade, to report any the upgrade broke. |
| `app_dirs` | list of paths | `/Applications`, `~/Applications` | Where apps are inventoried. |

## Tools on this Mac (detected by setup)

| Key | Type | Meaning |
|---|---|---|
| `brew` | path or `null` | The Homebrew executable. `null` turns off Homebrew inventory, audits and upgrades. |
| `npm_global` | `{prefix, node, npm}` or `null` | Where global npm packages live, and the node/npm that manage them. `null` turns off npm globals. |
| `path_node` | path or `null` | The `node` first on your PATH. Its version is checked before and after every upgrade, so an unexpected change is reported. |
| `runtimes` | list of `{label, path, product}` | Extra copies of Node or Bun to inventory. `product` is `node` or `bun`; `path` may be a glob (for example `~/.nvm/versions/node/*/bin/node`). |
| `google_updater` | path | Google's updater, used by `vulnwatch apply` for Chrome. |
| `chrome_team_id` | string | The Apple Team ID expected on Chrome's signature (`EQHXZ8M8AV`). |

## The check of this Mac

The `host` object controls [the check of this Mac](host.md). Every key in it is optional.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `host.enabled` | bool | `true` | Run the check of this Mac after the daily vulnerability check. |
| `host.quarantine` | bool | `false` | `true` = move known malware (certain cases only) into quarantine. `false` = report it and move nothing. |
| `host.agent_paths` | list of paths | `[]` | More places of your agents: folders laid out like `~/.claude`, folders of scripts, or single files. Globs are allowed, for example `["~/.my-agent", "~/work/my-agents/*", "~/Code/*/.my-agent"]`. [What is read in each](host.md#where-your-agents-are). |
| `host.bin_dirs` | list of paths | `[]` | More folders of commands to watch, besides `/usr/local/bin`, `/opt/homebrew/bin`, `~/.local/bin` and similar. |

## Sources and limits (leave as is unless you know why)

| Key | Type | Default | Meaning |
|---|---|---|---|
| `cooldown_hours` | int | `48` | A release must be at least this old before it is applied (`--accept-fresh` overrides it for one apply), and a malware hash must have been in the list for as long before a file is moved to quarantine. |
| `backfill_days` | int | `90` | How far back the first run reads cve.now. |
| `max_records_per_run` | int | `3000` | At most this many CVE records are downloaded per run; the rest stays queued for the next day. |
| `min_request_interval` | number | `0.2` | Seconds between any two requests. |
| `host_intervals` | object | `{"cve.now": 2.0}` | Per-host minimum interval in seconds; each host must be in `allowed_hosts`. |
| `allowed_hosts` | list | the source and registry hosts | The only hosts vulnwatch may contact, redirects included. |
| `osv_ecosystems` | list | `["npm", "PyPI"]` | OSV ecosystems to download. |
| `osv_zip_max_bytes` | int | `450000000` | Upper bound for an OSV export download. |
| `state_dir` | path | `~/Library/Application Support/vulnwatch` | Database and reports. |
| `log_dir` | path | `~/Library/Logs/vulnwatch` | Logs, the request log and `actions.jsonl`. |
| `aliases_file` | path | `aliases.json` | Maps advisory vendor/product names to installed software (relative to the config folder). |

**When a source fails for a moment.** A request that times out, is cut short, answers with something that is not JSON, or gets a 429 or a 5xx is made again, at most twice, after 2 and then 8 seconds (or what the server asks in `Retry-After`, up to a minute), and never sooner than `min_request_interval` and `host_intervals` allow. One host gets at most 12 such extra tries in a run, and none once its failed tries and the waits between them add up to 10 minutes, so a host that is down does not triple the run. A request that ran into its own time limit (two minutes to read an answer, thirty for a download) is not made again: a server that sends a byte at a time takes that time once. A try that began before the 10 minutes were used up still runs to its end, so the most a slow host can add is those 10 minutes and one more full try. Other answers (403, 404, a response over its size limit, a certificate that does not verify, a host that is not allowed) are not asked again. `brew update` is tried once more after 5 seconds. What still fails is reported as before: the source is incomplete, and the run is `partial`. Every try is in the request log.

## Exit codes of `vulnwatch run` and `vulnwatch host`

| Code | Meaning |
|---|---|
| 0 | Done (the report says whether every source answered and what could not be examined). |
| 1 | Invalid configuration or wrong user. |
| 2 | Suspected tampering: the installed copy does not match its manifest; nothing was fetched or applied. |
| 3 | No data, or the inventory failed; for `host`, the check failed or was stopped at its deadline. |
| 4 | Another run is still in progress (`host` and `restore` have a lock of their own, so they never keep `run` waiting). |
