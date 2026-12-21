"""Krebs on Security."""
from .rss import FeedCollector


class KrebsOnSecurity(FeedCollector):
    name = "krebs"
    label = "Krebs on Security"
    interval = 720
    weight = 60
    default_url = "https://krebsonsecurity.com/feed/"
