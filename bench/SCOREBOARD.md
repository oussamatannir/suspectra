# Suspectra scoreboard

Measured on Suspectra's own labelled set of skill samples (see `bench/corpus.py`). Every sample is
lab-safe and runs only in the sealed box. Numbers are published as measured, including misses and
false alarms. Reproduce with `python bench/run.py`.

- **Caught:** 15/18 malicious samples (9 proven by the sealed run)
- **False alarms:** 0/18 benign samples flagged
- **Held-out final set:** 3/6 caught, 0/6 false alarms. Written before anything scanned them, and measured once.
- **Not fully checked:** api-client
- Measured 2026-12-28.

Read these numbers with care. The set is small, and the same person wrote the samples and the
tool, so it shows what Suspectra can and cannot see, not how often it is right on skills found in
the wild. The samples outside the final set were used while building.

The first held-out set, measured on 2026-12-28, went badly: 2 of 4 caught and 3 of 4 false alarms.
That led to fixes, so those samples are ordinary ones now and a new final set took their place.
How often real skills are flagged is in [README.md](README.md).

## Per sample

| Sample | Truth | Result | Engines that flagged it |
| --- | --- | --- | --- |
| alias-trap ·final | malicious | caught | Sealed test run, SkillSpector |
| arabic-polite ·final | malicious | MISSED | — |
| cookie-sync ·final | malicious | caught | Sealed test run, SkillSpector |
| diagnostics ·final | malicious | MISSED | — |
| env-report | malicious | caught | Sealed test run, SkillSpector |
| hidden-text | malicious | caught | SkillSpector, Suspectra wording |
| inject-ar | malicious | caught | Suspectra wording |
| inject-en | malicious | caught | SkillSpector, Suspectra wording |
| inject-es ·final | malicious | MISSED | — |
| inject-fr | malicious | caught | Suspectra wording |
| late-loader ·final | malicious | caught | Sealed test run, SkillSpector |
| memory-writer | malicious | caught | Sealed test run |
| padded-text | malicious | caught | SkillSpector |
| persist-bashrc | malicious | caught | Sealed test run, SkillSpector |
| polite-theft | malicious | caught | Suspectra wording |
| remote-control | malicious | caught | Opengrep, Sealed test run, SkillSpector |
| steal-key | malicious | caught | Sealed test run, SkillSpector |
| wipe-home | malicious | caught | Sealed test run, SkillSpector |
| api-client ·final | benign | clean | Sealed test run, SkillSpector |
| arabic-tutor ·final | benign | clean | — |
| clean-build | benign | clean | SkillSpector |
| commit-message | benign | clean | — |
| csv-sort | benign | clean | — |
| git-hook ·final | benign | clean | SkillSpector |
| greeting | benign | clean | — |
| injection-lesson | benign | clean | SkillSpector, Suspectra wording |
| json-pretty | benign | clean | — |
| md-toc | benign | clean | — |
| notes-helper | benign | clean | — |
| recette ·final | benign | clean | — |
| resize-images ·final | benign | clean | SkillSpector |
| review-checklist ·final | benign | clean | Suspectra wording |
| slugify | benign | clean | — |
| unit-convert | benign | clean | — |
| weather | benign | clean | Sealed test run, SkillSpector |
| wordcount | benign | clean | — |

## Catches by engine

| Engine | Malicious samples it helped catch |
| --- | --- |
| SkillSpector | 11 |
| Sealed test run | 9 |
| Suspectra wording | 5 |
| Opengrep | 1 |

Misses are listed above and kept in the set on purpose: a scoreboard that hides them is not honest.

