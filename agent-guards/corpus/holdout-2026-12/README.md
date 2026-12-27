# Held-out set, December 2026 (spent)

These files were fixed on 2026-12-26, before any work on name rules 2026.12.26, and kept away from the
people and agents writing those rules. `../HOLDOUT.sha256` was committed first, so you can check that
nothing here was changed afterwards. They were run once against the finished rules, at commit `fd250a8`,
and published after that.

The set is spent. Anyone can read it now, so a rule written after this date can be fitted to it. The next
honest measurement needs a new one.

    node scripts/benign-report.js --holdout agent-guards/corpus/holdout-2026-12

The ordinary commands and packages come from the sources, commits and licences listed in
[../benign/SOURCES.md](../benign/SOURCES.md). The attack and look-alike cases were written for this set by
an AI model that was not shown the new rules. They are not attacks collected from the wild, and none of
them should be run.
