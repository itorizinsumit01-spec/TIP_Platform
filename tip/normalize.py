"""Common indicator schema, validation and sanitisation of untrusted feed input."""
import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

IOC_TYPES = ("ip", "domain", "url", "hash")
CVE_RE = re.compile(r"\bCVE-(?:19|20)\d{2}-\d{4,7}\b", re.I)
HASH_RE = re.compile(r"^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$")
DOMAIN_RE = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f​-‏‪-‮⁦-⁩]")


@dataclass
class Indicator:
    type: str
    value: str
    tags: list = field(default_factory=list)
    description: str = ""
    first_seen: str = None
    last_seen: str = None
    reference: str = None
    group: str = None            # indicators sharing a group are related
    cves: list = field(default_factory=list)
    country: str = None
    asn: str = None
    as_org: str = None
    weight: int = None           # overrides the source reputation weight


def clean_text(value, limit=500):
    return CONTROL_RE.sub(" ", str(value or "")).strip()[:limit]


def clean_tag(value):
    return re.sub(r"[^a-z0-9_.:+/-]+", "-", str(value).lower()).strip("-")[:48]


def refang(value):
    value = value.strip()
    value = re.sub(r"^hxxp", "http", value, flags=re.I)
    return value.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")


def valid_ip(value):
    """Return the canonical public address, or None. Private/reserved space is rejected."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    return str(ip) if ip.is_global and not ip.is_multicast else None


def valid_domain(value):
    value = value.strip().rstrip(".").lower()
    if not value.isascii():
        try:
            value = value.encode("idna").decode()
        except UnicodeError:
            return None
    return value if DOMAIN_RE.match(value) else None


def valid_url(value):
    if len(value) > 2048 or CONTROL_RE.search(value) or " " in value:
        return None
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https", "ftp") or not parts.hostname:
        return None
    host = parts.hostname
    if not (valid_ip(host) or valid_domain(host)):
        return None
    netloc = host.lower()
    if ":" in netloc:
        netloc = f"[{netloc}]"
    if port:
        netloc += f":{port}"
    return urlunsplit((parts.scheme.lower(), netloc, parts.path, parts.query, ""))


def canonical(ioc_type, value):
    value = refang(str(value))
    if ioc_type == "ip":
        return valid_ip(value)
    if ioc_type == "domain":
        return valid_domain(value)
    if ioc_type == "url":
        return valid_url(value)
    if ioc_type == "hash":
        value = value.lower()
        return value if HASH_RE.match(value) else None
    return None


def classify(value):
    """Guess the type of a bare value. Returns (type, canonical) or None."""
    value = refang(str(value))
    if "://" in value:
        order = ("url",)
    else:
        order = ("ip", "hash", "domain")
    for ioc_type in order:
        found = canonical(ioc_type, value)
        if found:
            return ioc_type, found
    return None


def host_of(ioc_type, value):
    if ioc_type == "url":
        return urlsplit(value).hostname
    return value if ioc_type == "domain" else None


def extract_cves(*texts):
    found = []
    for text in texts:
        for cve in CVE_RE.findall(str(text or "")):
            if cve.upper() not in found:
                found.append(cve.upper())
    return found
