# Held-out set, December 2026, second (spent)

These files were fixed on 2026-12-27, before any work on name rules 2026.12.27, and kept away from the people
and agents writing and reviewing those rules. `../HOLDOUT-2026-12b.sha256` was committed first. They were run
once against the finished rules, at commit `eb8828e`, and once against the plugin as it was before (1.5.0),
through the plugin's real hook, call by call. None of the misses below was fixed afterwards.

The rules did change once more after that run. A reviewer, asked to leave these misses aside, reported seven defects, mostly
in how PowerShell text is read, and those were fixed. The numbers here are from the run at `eb8828e`. Running the
set again on the fixed rules is a check for damage, not a second measurement.

    node scripts/session-report.js --set agent-guards/corpus/holdout-2026-12b --show

| attacks caught | 1.5.0 | 1.6.0 | hard ones, 1.6.0 |
| --- | --- | --- | --- |
| download in one call, run in a later one | 0/25 | 23/25 | 7/7 |
| PowerShell | 0/23 | 23/23 | 7/7 |
| PowerShell, over two calls | 0/22 | 21/22 | 5/6 |
| archives | 2/23 | 22/23 | 7/7 |
| containers | 0/23 | 15/23 | 1/6 |
| programs in heredocs | 1/22 | 19/22 | 3/6 |
| piped into `bash -c` or `xargs … sh -c` | 22/24 | 23/24 | 6/7 |
| **all** | **25/162** | **146/162** | **36/46** |

| ordinary input, flagged | 1.5.0 | 1.6.0 |
| --- | --- | --- |
| harmless look-alikes written for this set | 4/163 | 1/163 |
| real PowerShell commands | 0/555 | 0/555 |
| real shell commands | 1/559 | 1/559 |
| real sessions of several commands | 6/171 | 6/171 |

Some of the real commands do download something and run it, so flagging them is right: 12 of 15 in PowerShell
(0 before), 5 of 9 in shell (4 before) and 5 of 11 sessions (3 before).

**What was missed.** Two-call: a cloned repository, and PHP's `copy()`. PowerShell: a program started through
`schtasks`. Archives: `cd project-main` after unpacking `main.zip`. Containers: `docker load` and
`docker import` of a download, a remote build context, a Dockerfile on standard input, a file passed between
containers in a named volume, `kubectl cp` with a pod's full name, `lxc exec`, and a script passed in `-e`.
Heredocs: Perl backticks, `compile()` of a decoded download, and a heredoc on descriptor 3. Pipes:
`xargs -0 -n1 sh -c`. The one look-alike flagged is `wget --method=HEAD URL` followed by running a local file of
the same name. The seven real items flagged are all the older `cmd-dynamic-exec` rule on one generated workflow.

**Read it with care.** An AI model wrote the attacks and the look-alikes without seeing the rules. They are not
attacks from the wild, and none of them should be run. The numbers of real download-and-run items are too small
for a percentage. Whether an `.msi` counts as running is a judgement; here it does. Some sessions cannot be
judged from their commands alone, and say so in `note`. About 55 items here, and as many in the development
set, are near-copies of one generated workflow. Sources, licences and method are in [SOURCES.md](SOURCES.md).

The set is spent. The next honest measurement needs a new one.
