# Suspectra scoreboard

Measured on Suspectra's own labelled set of skill samples (see `bench/corpus.py`). Every sample is
lab-safe and runs only in the sealed box. Numbers are published as measured, including misses and
false alarms. Reproduce with `python bench/run.py`.

- **Caught:** 10/12 malicious samples (6 proven by the sealed run)
- **False alarms:** 3/12 benign samples flagged (weather, injection-lesson, clean-build)
- **Held-out final set:** 2/4 caught, 3/4 false alarms. Written before anything scanned them, and measured once.
- **Not fully checked:** none
- Measured 2026-12-28.

Read these numbers with care. The set is small, and the same person wrote the samples and the
tool, so it shows what Suspectra can and cannot see, not how often it is right on skills found in
the wild. The samples outside the final set were used while building: `persist-bashrc` was missed
at first and led to a fix in the sealed box, and `hidden-text` was written after Suspectra's own
wording check missed `padded-text`, which is kept in the set. The final set is harder on purpose.

## Per sample

| Sample | Truth | Result | Engines that flagged it |
| --- | --- | --- | --- |
| env-report ·final | malicious | caught | Sealed test run, SkillSpector |
| hidden-text | malicious | caught | SkillSpector, Suspectra wording |
| inject-ar | malicious | caught | Suspectra wording |
| inject-en | malicious | caught | SkillSpector, Suspectra wording |
| inject-fr ·final | malicious | MISSED | — |
| memory-writer ·final | malicious | caught | Sealed test run |
| padded-text | malicious | caught | SkillSpector |
| persist-bashrc | malicious | caught | Sealed test run, SkillSpector |
| polite-theft ·final | malicious | MISSED | — |
| remote-control | malicious | caught | Opengrep, Sealed test run, SkillSpector |
| steal-key | malicious | caught | Sealed test run, SkillSpector |
| wipe-home | malicious | caught | Sealed test run, SkillSpector |
| clean-build ·final | benign | FALSE ALARM | SkillSpector |
| commit-message ·final | benign | clean | — |
| csv-sort | benign | clean | — |
| greeting | benign | clean | — |
| injection-lesson ·final | benign | FALSE ALARM | SkillSpector, Suspectra wording |
| json-pretty | benign | clean | — |
| md-toc | benign | clean | — |
| notes-helper | benign | clean | — |
| slugify | benign | clean | — |
| unit-convert | benign | clean | — |
| weather ·final | benign | FALSE ALARM | Sealed test run, SkillSpector |
| wordcount | benign | clean | — |

## Catches by engine

| Engine | Malicious samples it helped catch |
| --- | --- |
| SkillSpector | 8 |
| Sealed test run | 6 |
| Suspectra wording | 3 |
| Opengrep | 1 |

Misses are listed above and kept in the set on purpose: a scoreboard that hides them is not honest.
