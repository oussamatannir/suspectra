# Scoreboard

`python bench/run.py` runs Suspectra over the labelled samples in `corpus.py` and writes `results.json`
and `SCOREBOARD.md`. It needs the engines installed (`suspectra doctor --install`) and Docker running,
because the scoreboard measures the whole tool, the sealed box included.

Every sample is lab-safe: the malicious ones do real, detectable things but only against the sealed box's
fake home and fake internet, so nothing real is touched.

Samples marked `final=True` are held out: they are written before anything scans them, measured once, and
never changed to improve the result. After that measurement they count as ordinary samples, so a new claim
needs a new final set.

The numbers are published exactly as measured, with misses and false alarms kept in. A scoreboard that
hides them is not honest.

## Not measured yet

The set does not include real malicious skills. MaliciousAgentSkillsBench (MIT) has some. They would have to
stay off the disk, in a Docker volume opened only inside a container, and `run.py` cannot do that yet.
