from suspectra.engines.base import Engine
from suspectra.engines.gitleaks import Gitleaks
from suspectra.engines.images import Images
from suspectra.engines.opengrep import Opengrep
from suspectra.engines.osv import OsvScanner
from suspectra.engines.sealed import SealedRun
from suspectra.engines.skillspector import SkillSpector
from suspectra.engines.wording import Wording
from suspectra.engines.zizmor import Zizmor

ENGINES: dict[str, list[Engine]] = {
    "skill": [SkillSpector(), Wording(), Opengrep(), Gitleaks(), OsvScanner(), Images(), SealedRun()],
    "scan": [Opengrep(), Gitleaks(), OsvScanner(), Zizmor()],
}
