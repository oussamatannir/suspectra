"""The exact engine versions we use, with the fingerprint each download must have.

To update an engine: change its version and fingerprints here, run the tests, and read its release notes.
"""

from dataclasses import dataclass, field

from suspectra import __version__

WINDOWS, LINUX, LINUX_ARM, MAC, MAC_ARM = (
    "windows-x64",
    "linux-x64",
    "linux-arm64",
    "macos-x64",
    "macos-arm64",
)


@dataclass(frozen=True, eq=False)  # each pin is its own thing, so it can be used as a key
class Pin:
    name: str
    version: str
    licence: str
    page: str
    program: str = ""  # file to start, without .exe
    url: str = ""  # {asset} is filled in from `assets`
    assets: dict[str, tuple[str, str]] = field(default_factory=dict)  # platform -> (file name, SHA-256)
    leave_out: tuple[str, ...] = ()  # files in the download that we do not use


def _release(repo: str, tag: str) -> str:
    return f"https://github.com/{repo}/releases/download/{tag}/{{asset}}"


SKILLSPECTOR = Pin(
    name="SkillSpector",
    version="2.14.0",
    licence="Apache-2.0",
    page="https://github.com/NVIDIA/skillspector",
    program="python",  # installed from data/skillspector.lock, which holds every package's fingerprint
)

OPENGREP = Pin(
    name="Opengrep",
    version="2.2.0",
    licence="LGPL-2.1",
    page="https://github.com/opengrep/opengrep",
    program="opengrep",
    url=_release("opengrep/opengrep", "v2.2.0"),
    assets={
        WINDOWS: (
            "opengrep_windows_x86.zip",
            "2e48572b683226f2ee4aa76dfc00e58118499e133a595c8bd2dd86c7aeac940c",
        ),
        LINUX: ("opengrep_linux_x86", "c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74"),
        LINUX_ARM: (
            "opengrep_linux_aarch64",
            "135a399a546e555f386dec49fd66ccd4a569245d0e304b0109974c98d97470ca",
        ),
        MAC: ("opengrep_osx_x86", "764387bef0eab6ce0ce211c4e7c515530a772c1bd08c28e6863963bbe77035fc"),
        MAC_ARM: ("opengrep_osx_arm64", "d7883ca87e3f6370cf3c86719ac478c688bbc91a6a959b52ed513b4e55f26618"),
    },
)

GITLEAKS = Pin(
    name="Gitleaks",
    version="8.30.1",
    licence="MIT",
    page="https://github.com/gitleaks/gitleaks",
    program="gitleaks",
    url=_release("gitleaks/gitleaks", "v8.30.1"),
    assets={
        WINDOWS: (
            "gitleaks_8.30.1_windows_x64.zip",
            "d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e",
        ),
        LINUX: (
            "gitleaks_8.30.1_linux_x64.tar.gz",
            "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
        ),
        LINUX_ARM: (
            "gitleaks_8.30.1_linux_arm64.tar.gz",
            "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080",
        ),
        MAC: (
            "gitleaks_8.30.1_darwin_x64.tar.gz",
            "dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709",
        ),
        MAC_ARM: (
            "gitleaks_8.30.1_darwin_arm64.tar.gz",
            "b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5",
        ),
    },
)

OSV = Pin(
    name="OSV-Scanner",
    version="2.8.1",
    licence="Apache-2.0",
    page="https://github.com/google/osv-scanner",
    program="osv-scanner",
    url=_release("google/osv-scanner", "v2.8.1"),
    assets={
        WINDOWS: (
            "osv-scanner_windows_amd64.exe",
            "aa70d283726977941ff7a0f227601f763b359b68d81f24e8514e7fe7b90809af",
        ),
        LINUX: (
            "osv-scanner_linux_amd64",
            "57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f",
        ),
        LINUX_ARM: (
            "osv-scanner_linux_arm64",
            "883a9bd165b837e92a745ec87d7a307d663420009f553d1a78415a399a7d63fc",
        ),
        MAC: ("osv-scanner_darwin_amd64", "a4c9f489224ef5e0696fb7bb4d85bacdf24b668107af0c072f91298d68662c45"),
        MAC_ARM: (
            "osv-scanner_darwin_arm64",
            "93c32a5854767fe0d99a5065ee082d9d9f62a20499b3dae2d0d7d21e62d84fe5",
        ),
    },
)

ZIZMOR = Pin(
    name="zizmor",
    version="1.33.1",
    licence="MIT",
    page="https://github.com/zizmorcore/zizmor",
    program="zizmor",
    url=_release("zizmorcore/zizmor", "v1.33.1"),
    assets={
        WINDOWS: (
            "zizmor-x86_64-pc-windows-msvc.zip",
            "f02ebeedf651da468b4de19d31f0609050af74e11be41dc46d82e355cf44f68b",
        ),
        LINUX: (
            "zizmor-x86_64-unknown-linux-gnu.tar.gz",
            "3e6a301c7a820a2501915f5a9de8c0486da82bdec7965f068477538a98743d43",
        ),
        LINUX_ARM: (
            "zizmor-aarch64-unknown-linux-gnu.tar.gz",
            "aa487c792a7cbbe86e4f8dccd3b66de33b3b51813c090aaa0842d7ea08a3fc35",
        ),
        MAC: (
            "zizmor-x86_64-apple-darwin.tar.gz",
            "8b609d38243c6dd6ddd29bf93d02d886eb507383fe4735b1cde73e66e4de4f29",
        ),
        MAC_ARM: (
            "zizmor-aarch64-apple-darwin.tar.gz",
            "68516d45723aac36e9c87c47d56e8418009fcb919c6ceb44514d85b9d0c1c011",
        ),
    },
)

_RULES_COMMIT = "f2cb7e0e7a3849248593bc46c64d6670269c3d94"
# GitHub may repack this archive one day, so its fingerprint is taken over the unpacked files instead.
APIIRO = Pin(
    name="Apiiro rules",
    version=_RULES_COMMIT[:7],
    licence="MIT",
    page="https://github.com/apiiro/malicious-code-ruleset",
    url=f"https://codeload.github.com/apiiro/malicious-code-ruleset/tar.gz/{_RULES_COMMIT}",
    assets={"any": ("rules.tar.gz", "bc2467b05bcd34e632179a3c07f1e26d3c4163a4bdc09ed0656846c039b94aa5")},
    leave_out=("php_obfuscation_declarations.yml",),  # Opengrep 2.2.0 cannot read this one
)

BOX = Pin(
    name="Sealed test run",
    version=__version__,
    licence="Apache-2.0",
    page="https://github.com/oussamatannir/suspectra",
)

PINS = (SKILLSPECTOR, OPENGREP, GITLEAKS, OSV, ZIZMOR, APIIRO, BOX)
