"""Emerging Threats compromised-IP list."""
from .base import TextListCollector


class EmergingThreats(TextListCollector):
    name = "emerging_threats"
    label = "Emerging Threats"
    category = "IOC"
    interval = 60
    weight = 65
    default_url = "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"
    tags = ("compromised",)
    description = "Known compromised or hostile host"
