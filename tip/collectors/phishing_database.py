"""Phishing.Database: newly observed phishing domains."""
from .base import TextListCollector


class PhishingDatabase(TextListCollector):
    name = "phishing_database"
    label = "Phishing.Database"
    category = "IOC"
    interval = 30
    weight = 65
    default_url = ("https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/"
                   "master/phishing-domains-NEW-today/phishing-domains-NEW-today1.txt")
    ioc_type = "domain"
    tags = ("phishing",)
    description = "Newly reported phishing domain"

    def run(self, state):
        # the "new today" file is legitimately empty just after it rolls over
        return self.store(self.parse(self.fetch(self.url)))
