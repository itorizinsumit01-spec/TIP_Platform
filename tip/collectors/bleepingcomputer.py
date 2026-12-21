"""BleepingComputer."""
from .rss import FeedCollector


class BleepingComputer(FeedCollector):
    name = "bleepingcomputer"
    label = "BleepingComputer"
    interval = 720
    weight = 50
    default_url = "https://www.bleepingcomputer.com/feed/"
