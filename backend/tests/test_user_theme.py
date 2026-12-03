"""The interface theme preference (Day / Night / System) is saved on the account and returned by /api/auth/me."""
from .test_api import api, login  # noqa: F401  (api is a fixture)


async def test_theme_preference_round_trip(api):  # noqa: F811
    h = await login(api, "analyst1")
    assert (await api.get("/api/auth/me")).json()["theme"] == ""          # not chosen yet: the browser's choice applies
    for t in ("light", "system", "dark"):
        r = await api.put("/api/auth/me/preferences", json={"theme": t}, headers=h)
        assert r.status_code == 200 and r.json()["theme"] == t
    assert (await api.get("/api/auth/me")).json()["theme"] == "dark"
    assert (await api.put("/api/auth/me/preferences", json={"theme": "neon"}, headers=h)).status_code == 422
    # other preferences are untouched by a theme-only update
    assert (await api.put("/api/auth/me/preferences", json={"timezone": "Asia/Kolkata"}, headers=h)).json()["theme"] == "dark"
