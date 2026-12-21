"""Microsoft Security Response Center update guide."""
from .rss import FeedCollector


class Msrc(FeedCollector):
    name = "msrc"
    label = "Microsoft MSRC"
    interval = 360
    weight = 90
    default_url = "https://api.msrc.microsoft.com/update-guide/rss"
