"""Blocklist.de: brute-force and attack source IPs."""
from .base import TextListCollector


class BlocklistDe(TextListCollector):
    name = "blocklist_de"
    label = "Blocklist.de"
    category = "IOC"
    enabled_by_default = False       # bulk scanner list / stale feed: off unless you want it
    interval = 30
    weight = 55
    default_url = "https://lists.blocklist.de/lists/all.txt"
    tags = ("brute-force", "attacker")
    description = "Reported attacking host (SSH, mail, web, FTP, SIP)"
