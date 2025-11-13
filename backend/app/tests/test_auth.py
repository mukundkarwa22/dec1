
def test_login_and_refresh(client, admin_creds):
    # login
    resp = client.post("/auth/login", json=admin_creds)
    assert resp.status_code == 200
    data = resp.json()
    assert "access_token" in data
    # server should set a refresh_token cookie
    assert "set-cookie" in resp.headers or client.cookies.get("refresh_token") is not None

    # use refresh endpoint (TestClient keeps cookies)
    resp2 = client.post("/auth/refresh")
    assert resp2.status_code == 200
    assert "access_token" in resp2.json()

    # logout
    resp3 = client.post("/auth/logout")
    assert resp3.status_code == 200
    assert resp3.json().get("detail") == "Logged out"
