"""Server-side User-Agent classification (browser, major version, OS, device class). Deliberately small: RUM needs
families for breakdowns, not full device databases. The SDK's own claims about the browser are not used."""
from __future__ import annotations

import re

_BROWSERS = (   # order matters: Edge and Opera contain "Chrome", Chrome contains "Safari"
    ("Edge", re.compile(r"Edg(?:e|A|iOS)?/(\d+)")),
    ("Opera", re.compile(r"(?:OPR|Opera)/(\d+)")),
    ("Samsung Internet", re.compile(r"SamsungBrowser/(\d+)")),
    ("Firefox", re.compile(r"(?:Firefox|FxiOS)/(\d+)")),
    ("Chrome", re.compile(r"(?:Chrome|CriOS)/(\d+)")),
    ("Safari", re.compile(r"Version/(\d+)[\d.]* (?:Mobile/\S+ )?Safari/")),
)
_BOTS = re.compile(r"bot|crawler|spider|crawling|headless|lighthouse|pingdom|uptime|monitor", re.I)


def parse(ua: str) -> dict:
    ua = (ua or "")[:512]
    if not ua:
        return {"browser": "Unknown", "browser_version": "", "os": "Unknown", "device": "unknown", "bot": False}
    bot = bool(_BOTS.search(ua))
    browser, ver = "Other", ""
    for name, rx in _BROWSERS:
        m = rx.search(ua)
        if m:
            browser, ver = name, m.group(1)
            break
    if re.search(r"iPhone|iPad|iPod", ua):
        os_ = "iOS"
    elif "Android" in ua:
        os_ = "Android"
    elif "Windows" in ua:
        os_ = "Windows"
    elif "Mac OS X" in ua or "Macintosh" in ua:
        os_ = "macOS"
    elif "CrOS" in ua:
        os_ = "ChromeOS"
    elif "Linux" in ua:
        os_ = "Linux"
    else:
        os_ = "Other"
    if re.search(r"iPad|Tablet", ua) or ("Android" in ua and "Mobile" not in ua):
        device = "tablet"
    elif re.search(r"Mobi|iPhone|iPod", ua):
        device = "mobile"
    else:
        device = "desktop"
    return {"browser": browser, "browser_version": ver, "os": os_, "device": "bot" if bot else device, "bot": bot}
