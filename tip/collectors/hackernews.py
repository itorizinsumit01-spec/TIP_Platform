"""The Hacker News."""
from .rss import FeedCollector


class TheHackerNews(FeedCollector):
    name = "hackernews"
    label = "The Hacker News"
    interval = 720
    weight = 50
    default_url = "https://feeds.feedburner.com/TheHackersNews"
