"""Every icon the pages and the web app manifest point to has to exist."""

import re


def test_page_icons_and_manifest_are_served_without_login(unauthenticated_client):
    html = unauthenticated_client.get("/login").text
    links = re.findall(r'<link rel="(?:icon|apple-touch-icon|manifest)"[^>]*href="([^"]+)"', html)
    links += re.findall(r'<link rel="icon" id="tab-icon" href="([^"]+)"', html)
    manifest = unauthenticated_client.get("/static/site.webmanifest").json()
    links += [icon["src"] for icon in manifest["icons"]]
    links.append("/static/icons/tab-alert.svg")
    assert len(links) >= 8
    for link in links:
        assert unauthenticated_client.get(link).status_code == 200, link
