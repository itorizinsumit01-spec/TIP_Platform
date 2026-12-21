"""Registry of all sources in the integration plan."""
from .bleepingcomputer import BleepingComputer
from .blocklist_de import BlocklistDe
from .cins_army import CinsArmy
from .cisa_advisories import CisaAdvisories
from .cisa_kev import CisaKev
from .emerging_threats import EmergingThreats
from .epss import Epss
from .feodo import FeodoTracker
from .geoip import GeoIpDownload
from .greensnow import GreenSnow
from .hackernews import TheHackerNews
from .krebs import KrebsOnSecurity
from .local_feeds import LocalFeeds
from .malwarebazaar import MalwareBazaar
from .msrc import Msrc
from .nvd import NistNvd
from .openphish import OpenPhish
from .otx import AlienVaultOTX
from .phishing_database import PhishingDatabase
from .sans_isc import SansIsc
from .threatfox import ThreatFox
from .urlhaus import UrlHaus

ALL = [FeodoTracker, BlocklistDe, EmergingThreats, CinsArmy, GreenSnow, OpenPhish, PhishingDatabase,
       AlienVaultOTX, MalwareBazaar, UrlHaus, ThreatFox, CisaKev, NistNvd, Epss, CisaAdvisories, Msrc, SansIsc,
       TheHackerNews, BleepingComputer, KrebsOnSecurity, LocalFeeds, GeoIpDownload]
REGISTRY = {cls.name: cls for cls in ALL}


def label_for(source):
    if source in REGISTRY:
        return REGISTRY[source].label
    if source.startswith("local:"):
        return source[6:].upper() if len(source) < 14 else source[6:].replace("-", " ").title()
    return source.replace("manual:", "Manual: ") if source.startswith("manual:") else source
