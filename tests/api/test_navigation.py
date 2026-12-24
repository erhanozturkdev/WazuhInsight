"""The navigation line every logged-in page shares (templates/_map.html)."""

import re

import pytest

from dashboard_core import alerts


@pytest.fixture
def held_alerts():
    """Fills the in-memory alert list for one test and empties it after."""
    alerts.alerts.clear()
    yield alerts.alerts
    alerts.alerts.clear()


def current_station(html):
    return re.findall(r'<a[^>]*aria-current="?page"?[^>]*>.*?<b>([^<]+)</b>', html, re.S)


@pytest.mark.parametrize("url, station", [
    ("/", "Overview"),
    ("/agents", "Agents"),
    ("/pipeline?tab=collect", "Collect"),
    ("/pipeline?tab=parse", "Parse"),
    ("/alerting?tab=email", "Email"),
    ("/alerting?tab=integrations", "Integrations"),
])
def test_the_line_marks_the_open_station(authenticated_client, api_with_config, url, station):
    assert current_station(authenticated_client.get(url).text) == [station]


def test_counts_only_level_ten_and_above_as_critical(held_alerts):
    held_alerts.extend({"level": v} for v in (3, 9, 10, "12", "Not specified", None))
    assert alerts.alert_counts() == {"total": 6, "critical": 2}


def test_the_line_shows_the_counts(authenticated_client, api_stub, held_alerts):
    api_stub.set("/", {"error": 0, "data": {"affected_items": [], "failed_items": []}})
    held_alerts.extend({"level": v} for v in (3, 12))
    assert "2 alerts, 1 critical" in authenticated_client.get("/agents").text
