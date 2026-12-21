"""CISA cybersecurity advisories."""
from .rss import FeedCollector


class CisaAdvisories(FeedCollector):
    name = "cisa_advisories"
    label = "CISA Advisories"
    interval = 360
    weight = 90
    default_url = "https://www.cisa.gov/cybersecurity-advisories/all.xml"
