"""SANS Internet Storm Center handler diaries."""
from .rss import FeedCollector


class SansIsc(FeedCollector):
    name = "sans_isc"
    label = "SANS ISC"
    interval = 360
    weight = 70
    default_url = "https://isc.sans.edu/rssfeed_full.xml"
