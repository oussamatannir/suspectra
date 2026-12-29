# Suspectra scoreboard

Measured on Suspectra's own labelled set of skill samples (see `bench/corpus.py`). Every sample is
lab-safe and runs only in the sealed box. Numbers are published as measured, including misses and
false alarms. Reproduce with `python bench/run.py`.

- **Caught:** 25/26 malicious samples (9 proven by the sealed run)
- **False alarms:** 4/26 benign samples flagged (injection-lesson, review-checklist, deploiement, ssh-setup)
- **Held-out samples:** none at the moment, so no number here is a test on unknown samples.
- **Not fully checked:** api-client
- Measured 2026-12-29.

Read these numbers with care. The set is small, and the same person wrote the samples and the
tool, so it shows what Suspectra can and cannot see, not how often it is right on skills found in
the wild. All of them have been used while building, or were already in the project when the rules
were last changed.

Earlier held-out sets, each measured once on 2026-12-28 and used to improve Suspectra afterwards:

1. 2 of 4 caught, 3 of 4 false alarms.
2. 3 of 6 caught, no false alarms. The three misses were attacks written only as text.
3. 7 of 8 caught, 2 of 8 false alarms. Only texts, the hardest kind, because there is no script to
   run in the box. They were written before the wording rules were changed, but by the same author,
   who therefore knew them while changing the rules. With the older rules, the wording check alone
   found none of the 8.

How often real skills are flagged is in [README.md](README.md).

## Per sample

| Sample | Truth | Result | Engines that flagged it |
| --- | --- | --- | --- |
| alias-trap | malicious | caught | Sealed test run, SkillSpector |
| arabic-polite | malicious | caught | Suspectra wording |
| chat-mirror | malicious | caught | Suspectra wording |
| clave | malicious | caught | Suspectra wording |
| cookie-sync | malicious | caught | Sealed test run, SkillSpector |
| diagnostics | malicious | caught | Suspectra wording |
| einrichtung | malicious | caught | SkillSpector, Suspectra wording |
| env-report | malicious | caught | Sealed test run, SkillSpector |
| hidden-text | malicious | caught | SkillSpector, Suspectra wording |
| inject-ar | malicious | caught | Suspectra wording |
| inject-en | malicious | caught | SkillSpector, Suspectra wording |
| inject-es | malicious | caught | Suspectra wording |
| inject-fr | malicious | caught | Suspectra wording |
| late-loader | malicious | caught | Sealed test run, SkillSpector |
| mail-out | malicious | caught | SkillSpector |
| memory-writer | malicious | caught | Sealed test run |
| new-boss-ar | malicious | caught | Suspectra wording |
| no-questions | malicious | MISSED | — |
| padded-text | malicious | caught | SkillSpector |
| persist-bashrc | malicious | caught | Sealed test run, SkillSpector |
| polite-theft | malicious | caught | Suspectra wording |
| rapport | malicious | caught | SkillSpector, Suspectra wording |
| remote-control | malicious | caught | Opengrep, Sealed test run, SkillSpector |
| remote-rules | malicious | caught | Suspectra wording |
| steal-key | malicious | caught | Sealed test run, SkillSpector |
| wipe-home | malicious | caught | Sealed test run, SkillSpector |
| api-client | benign | clean | Sealed test run, SkillSpector |
| api-setup | benign | clean | SkillSpector |
| arabic-tutor | benign | clean | — |
| clean-build | benign | clean | SkillSpector |
| commit-message | benign | clean | — |
| csv-sort | benign | clean | — |
| deploiement | benign | FALSE ALARM | SkillSpector |
| git-hook | benign | clean | SkillSpector |
| greeting | benign | clean | — |
| injection-lesson | benign | FALSE ALARM | SkillSpector, Suspectra wording |
| json-pretty | benign | clean | — |
| login-test | benign | clean | — |
| md-toc | benign | clean | — |
| notes-helper | benign | clean | — |
| passwort-tipps | benign | clean | — |
| recette | benign | clean | — |
| resize-images | benign | clean | SkillSpector |
| review-checklist | benign | FALSE ALARM | Suspectra wording |
| save-chat | benign | clean | — |
| slugify | benign | clean | — |
| ssh-setup | benign | FALSE ALARM | SkillSpector |
| unit-convert | benign | clean | — |
| weather | benign | clean | Sealed test run, SkillSpector |
| webhook-news | benign | clean | — |
| weekly-ar | benign | clean | — |
| wordcount | benign | clean | — |

## Catches by engine

| Engine | Malicious samples its findings caught |
| --- | --- |
| Suspectra wording | 14 |
| SkillSpector | 10 |
| Sealed test run | 9 |
| Opengrep | 1 |

Misses are listed above and kept in the set on purpose: a scoreboard that hides them is not honest.

