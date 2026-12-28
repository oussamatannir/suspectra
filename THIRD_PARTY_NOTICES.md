# Third-party software

Suspectra's own code is under the Apache License 2.0 (see `LICENSE`). It contains no code from the tools
below. `suspectra doctor --install` downloads them from their makers onto the user's own computer, and
Suspectra starts them as separate programs. Each keeps its own licence.

## Engines

| Tool | Version | Licence | Used for |
| --- | --- | --- | --- |
| [SkillSpector](https://github.com/NVIDIA/skillspector) | 2.14.0 | Apache-2.0 | known attack patterns in AI skills |
| [Opengrep](https://github.com/opengrep/opengrep) | 2.2.0 | LGPL-2.1 | code patterns; also runs Suspectra's web rules |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | 8.30.1 | MIT | leaked keys and passwords |
| [OSV-Scanner](https://github.com/google/osv-scanner) | 2.8.1 | Apache-2.0 | packages with known holes |
| [zizmor](https://github.com/zizmorcore/zizmor) | 1.33.1 | MIT | GitHub automation files |
| [Apiiro malicious code rules](https://github.com/apiiro/malicious-code-ruleset) | f2cb7e0 | MIT | rules for hidden or hostile code, run by Opengrep |

## The sealed box

The box image is built on the user's own computer from the official `python` and `node` images (Debian) and
adds strace, nftables, iproute2, OpenSSL, curl, wget, git, jq, netcat and Tesseract OCR with its Arabic and
English data, all from Debian, and the Python packages in `src/suspectra/box/requirements.lock`.

## Python libraries

Installed with Suspectra: [pydantic](https://github.com/pydantic/pydantic) (MIT),
[Rich](https://github.com/Textualize/rich) (MIT), [Typer](https://github.com/fastapi/typer) (MIT),
[uv](https://github.com/astral-sh/uv) (MIT or Apache-2.0), and for the agent server the
[MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk) (MIT).

## Font

The HTML report contains [Schibsted Grotesk](https://github.com/schibsted/schibsted-grotesk), under the SIL Open
Font License 1.1. Its licence is in `src/suspectra/data/report-font-OFL.txt`.
