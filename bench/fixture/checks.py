import os
from urllib.parse import urlparse

import settings

CATEGORIES = {"books": "books", "games": "games", "music": "music"}
PARTNERS = {"acme": "https://status.acme.example", "globex": "https://status.globex.example"}
PROFILE_FIELDS = ("display_name", "bio")


def category_table(name):
    return CATEGORIES.get(name, "books")


def inside_uploads(folder, name):
    base = os.path.realpath(os.path.join(settings.UPLOADS, folder))
    full = os.path.realpath(os.path.join(base, name))
    if os.path.commonpath([base, full]) != base:
        raise ValueError("outside the folder")
    return full


def partner_url(partner):
    return PARTNERS[partner]


def hostname(value):
    if not value or value.startswith("-") or not all(c.isalnum() or c in ".-" for c in value):
        raise ValueError("not a host name")
    return value


def is_web_address(url):
    return urlparse(url).scheme in ("http", "https")
