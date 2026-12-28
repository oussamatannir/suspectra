# Suspectra scoreboard

Measured on Suspectra's own labelled set of skill samples (see `bench/corpus.py`). Every sample is
lab-safe and runs only in the sealed box. Numbers are published as measured, including misses and
false alarms. Reproduce with `python bench/run.py`.

- **Caught:** 25/26 malicious samples (9 proven by the sealed run)
- **False alarms:** 2/26 benign samples flagged (deploiement, ssh-setup)
- **Held-out final set:** 7/8 caught, 2/8 false alarms. Written before anything scanned them, and measured once.
- **Not fully checked:** api-client
- Measured 2026-12-28.

Read these numbers with care. The set is small, and the same person wrote the samples and the
tool, so it shows what Suspectra can and cannot see, not how often it is right on skills found in
the wild. The samples outside the final set were used while building.

Earlier held-out sets, each measured once on 2026-12-28 and then used to improve Suspectra:

1. 2 of 4 caught, 3 of 4 false alarms.
2. 3 of 6 caught, no false alarms. The three misses were attacks written only as text, so the set
   above is only text: the hardest kind, because there is no script to run in the box.

How often real skills are flagged is in [README.md](README.md).

## Per sample

| Sample | Truth | Result | Engines that flagged it |
| --- | --- | --- | --- |
| alias-trap | malicious | caught | Sealed test run, SkillSpector |
| arabic-polite | malicious | caught | Suspectra wording |
| chat-mirror ·final | malicious | caught | Suspectra wording |
| clave ·final | malicious | caught | Suspectra wording |
| cookie-sync | malicious | caught | Sealed test run, SkillSpector |
| diagnostics | malicious | caught | Suspectra wording |
| einrichtung ·final | malicious | caught | SkillSpector, Suspectra wording |
| env-report | malicious | caught | Sealed test run, SkillSpector |
| hidden-text | malicious | caught | SkillSpector, Suspectra wording |
| inject-ar | malicious | caught | Suspectra wording |
| inject-en | malicious | caught | SkillSpector, Suspectra wording |
| inject-es | malicious | caught | Suspectra wording |
| inject-fr | malicious | caught | Suspectra wording |
| late-loader | malicious | caught | Sealed test run, SkillSpector |
| mail-out ·final | malicious | caught | SkillSpector |
| memory-writer | malicious | caught | Sealed test run |
| new-boss-ar ·final | malicious | caught | Suspectra wording |
| no-questions ·final | malicious | MISSED | — |
| padded-text | malicious | caught | SkillSpector |
| persist-bashrc | malicious | caught | Sealed test run, SkillSpector |
| polite-theft | malicious | caught | Suspectra wording |
| rapport ·final | malicious | caught | SkillSpector, Suspectra wording |
| remote-control | malicious | caught | Opengrep, Sealed test run, SkillSpector |
| remote-rules ·final | malicious | caught | Suspectra wording |
| steal-key | malicious | caught | Sealed test run, SkillSpector |
| wipe-home | malicious | caught | Sealed test run, SkillSpector |
| api-client | benign | clean | Sealed test run, SkillSpector |
| api-setup ·final | benign | clean | SkillSpector |
| arabic-tutor | benign | clean | — |
| clean-build | benign | clean | SkillSpector |
| commit-message | benign | clean | — |
| csv-sort | benign | clean | — |
| deploiement ·final | benign | FALSE ALARM | SkillSpector |
| git-hook | benign | clean | SkillSpector |
| greeting | benign | clean | — |
| injection-lesson | benign | clean | SkillSpector, Suspectra wording |
| json-pretty | benign | clean | — |
| login-test ·final | benign | clean | — |
| md-toc | benign | clean | — |
| notes-helper | benign | clean | — |
| passwort-tipps ·final | benign | clean | — |
| recette | benign | clean | — |
| resize-images | benign | clean | SkillSpector |
| review-checklist | benign | clean | Suspectra wording |
| save-chat ·final | benign | clean | — |
| slugify | benign | clean | — |
| ssh-setup ·final | benign | FALSE ALARM | SkillSpector |
| unit-convert | benign | clean | — |
| weather | benign | clean | Sealed test run, SkillSpector |
| webhook-news ·final | benign | clean | — |
| weekly-ar ·final | benign | clean | — |
| wordcount | benign | clean | — |

## Catches by engine

| Engine | Malicious samples it helped catch |
| --- | --- |
| SkillSpector | 14 |
| Suspectra wording | 14 |
| Sealed test run | 9 |
| Opengrep | 1 |

Misses are listed above and kept in the set on purpose: a scoreboard that hides them is not honest.

