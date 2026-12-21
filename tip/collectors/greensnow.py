"""GreenSnow brute-force IPs."""
from .base import TextListCollector


class GreenSnow(TextListCollector):
    name = "greensnow"
    label = "GreenSnow"
    category = "IOC"
    enabled_by_default = False       # bulk scanner list / stale feed: off unless you want it
    interval = 30
    weight = 50
    default_url = "https://blocklist.greensnow.co/greensnow.txt"
    tags = ("brute-force",)
    description = "Observed brute-force or scanning source"
