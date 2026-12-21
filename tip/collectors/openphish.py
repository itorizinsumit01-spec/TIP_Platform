"""OpenPhish community feed: live phishing URLs."""
from .base import TextListCollector


class OpenPhish(TextListCollector):
    name = "openphish"
    label = "OpenPhish"
    category = "IOC"
    interval = 15
    weight = 75
    default_url = "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"
    ioc_type = "url"
    tags = ("phishing",)
    description = "Live phishing URL"
