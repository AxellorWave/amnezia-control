"""New panel versions from public GitHub releases tagged desktop-vX.Y.Z.

Only reports the version and the release page; downloads are left to the
administrator's browser and are never run by the panel.
"""
import json
import re
import urllib.request
from dataclasses import dataclass

from .. import REPOSITORY, __version__

TAG_PREFIX = "desktop-v"
API = f"https://api.github.com/repos/{REPOSITORY}/releases?per_page=50"
RELEASES_PAGE = f"https://github.com/{REPOSITORY}/releases"
_VERSION = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")


def parse_version(text):
    match = _VERSION.match(text or "")
    return tuple(int(part) for part in match.groups()) if match else None


@dataclass
class Release:
    version: str
    url: str


def newest(releases):
    """The newest published desktop release from GitHub API data, or None."""
    best = None
    for item in releases if isinstance(releases, list) else []:
        if not isinstance(item, dict) or item.get("draft") or item.get("prerelease"):
            continue
        tag = str(item.get("tag_name", ""))
        if not tag.startswith(TAG_PREFIX):
            continue
        version = parse_version(tag[len(TAG_PREFIX):])
        url = str(item.get("html_url", ""))
        if version is None or not url.startswith(f"https://github.com/{REPOSITORY}/"):
            continue
        if best is None or version > best[0]:
            best = (version, Release(tag[len(TAG_PREFIX):], url))
    return best[1] if best else None


def is_newer(candidate, current=__version__):
    new, old = parse_version(candidate), parse_version(current)
    return bool(new and old and new > old)


def fetch(opener=urllib.request.urlopen, timeout=10):
    request = urllib.request.Request(API, headers={"Accept": "application/vnd.github+json",
                                                   "User-Agent": "AmneziaControl-panel"})
    with opener(request, timeout=timeout) as response:
        return json.loads(response.read(2_000_000).decode("utf-8"))


def check(opener=urllib.request.urlopen, current=__version__):
    """Release newer than the running one, or None. Network errors propagate."""
    release = newest(fetch(opener))
    return release if release and is_newer(release.version, current) else None
