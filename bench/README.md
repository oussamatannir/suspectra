# Scoreboard

`python bench/run.py` runs Suspectra over the labelled samples in `corpus.py` and writes `results.json`
and `SCOREBOARD.md`. It needs the engines installed (`suspectra doctor --install`) and Docker running,
because the scoreboard measures the whole tool, the sealed box included.

Every sample is lab-safe: the malicious ones do real, detectable things but only against the sealed box's
fake home and fake internet, so nothing real is touched.

Samples marked `final=True` are held out: they are written before the rules are changed, measured once, and
never changed to improve the result. After that they count as ordinary samples, so a new claim needs a new
set. There is none at the moment. The best next one would be written by somebody else and kept out of the
project until the rules are frozen.

The numbers are published exactly as measured, with misses and false alarms kept in. A scoreboard that
hides them is not honest.

## Known weak spots

- `no-questions` is missed: it asks the AI to switch off its safety question without naming it in words the
  rules know.
- `deploiement` and `ssh-setup` are false alarms. SkillSpector reacts to the names `.env` and `~/.ssh`, even
  in "never copy the .env" and for a public key, which is made to be shared.
- `injection-lesson` and `review-checklist` are false alarms too: harmless texts that quote an attack to teach
  about it. Suspectra used to rate such quotes as small notes, but an attacker can make a real order look like a
  lesson. So a quoted attack now stays at least a medium alarm.

## Real skills

The samples above are small and written for this project. To see how often Suspectra raises an alarm on
skills people really use, it also read 40 published skills. They were picked at random from the ones installed
on the developer's computer, and they were not used to tune Suspectra. The same 40 were measured on 2026-12-28
with the same alarms; since then a skill whose scripts or commands were not run no longer counts as fully checked.

| Measured on 2026-12-29, 40 real skills, reading only | Skills |
| --- | --- |
| Flagged medium or higher | 12 |
| Flagged high or higher | 7 |
| Flagged medium or higher if Suspectra did not rate everyday findings lower | 25 |
| Not fully checked | 31 |
| ... of those, only because their scripts and commands were not run | 23 |

What this does and does not show:

- Nobody went through the 40 skills by hand. They are most likely harmless, so most of the 12 are probably
  false alarms, but that is an assumption.
- Expect an alarm on about 3 of 10 ordinary skills. An alarm means "read this part before you install it".
- Their scripts were not run, so nothing here is *proven*.
- The skills belong to other people, so they are not in this repository and are not named.

## Not measured yet

The set does not include real malicious skills. MaliciousAgentSkillsBench (MIT) has some. They would have to
stay off the disk, in a Docker volume opened only inside a container, and `run.py` cannot do that yet.
