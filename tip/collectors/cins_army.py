"""CINS Army bad-reputation IPs."""
from .base import TextListCollector


class CinsArmy(TextListCollector):
    name = "cins_army"
    label = "CINS Army"
    category = "IOC"
    enabled_by_default = False       # bulk scanner list / stale feed: off unless you want it
    interval = 60
    weight = 55
    default_url = "https://cinsscore.com/list/ci-badguys.txt"
    tags = ("bad-reputation",)
    description = "Poor CINS reputation score"
