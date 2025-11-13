
def test_create_and_list_orders(client, creds_manager):
    r = client.post("/auth/login", json=creds_manager)
    token = r.json().get("access_token")
    headers = {"Authorization": f"Bearer {token}"}

    order = {"customer_name":"Cust1","items":[{"product_id":"p1","quantity":2}]}
    r2 = client.post("/orders", json=order, headers=headers)
    assert r2.status_code == 200
    ord_created = r2.json()
    assert "id" in ord_created

    r3 = client.get("/orders", headers=headers)
    assert r3.status_code == 200
    lst = r3.json()
    assert isinstance(lst, list)
