
def test_create_and_list_products(client, creds_admin):
    # login first to get token
    r = client.post("/auth/login", json=creds_admin)
    assert r.status_code == 200
    token = r.json().get("access_token")

    headers = {"Authorization": f"Bearer {token}"}
    prod = {
        "code":"P-TEST-001",
        "name":"Test Product",
        "type":"FINISHED",
        "per_piece_rate": 12.5,
        "raw_material_per_piece": 4.0
    }
    r2 = client.post("/products", json=prod, headers=headers)
    assert r2.status_code == 200 or r2.status_code == 201
    j = r2.json()
    assert j.get("code") == prod["code"]

    r3 = client.get("/products", headers=headers)
    assert r3.status_code == 200
    lst = r3.json()
    assert any(p.get("code") == "P-TEST-001" for p in lst)
