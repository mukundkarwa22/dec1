
def test_create_and_update_assignment(client, creds_manager, creds_worker):
    # manager login for creating assignment
    r = client.post("/auth/login", json=creds_manager)
    token_mgr = r.json().get("access_token")
    headers_mgr = {"Authorization": f"Bearer {token_mgr}"}

    # create product
    prod = {"code":"P-LAB-001","name":"LabProduct","type":"FINISHED","per_piece_rate":5.0,"raw_material_per_piece":2.0}
    client.post("/products", json=prod, headers=headers_mgr)
    rplist = client.get("/products", headers=headers_mgr).json()
    pid = rplist[0].get("id")

    # create laborer
    lab = {"name":"Worker1","contact":"123","address":"addr"}
    client.post("/laborers", json=lab, headers=headers_mgr)
    llist = client.get("/laborers", headers=headers_mgr).json()
    lid = llist[0].get("id")

    # manager creates assignment
    assign = {"laborer_id": lid, "product_id": pid, "material_weight_given":100, "pieces_expected":10}
    r2 = client.post("/labor-assignments", json=assign, headers=headers_mgr)
    assert r2.status_code == 200
    aid = r2.json().get("id")

    # worker login for updating
    r3 = client.post("/auth/login", json=creds_worker)
    token_worker = r3.json().get("access_token")
    headers_worker = {"Authorization": f"Bearer {token_worker}"}

    update_data = {"pieces_completed": 10}
    r4 = client.put(f"/labor-assignments/{aid}", json=update_data, headers=headers_worker)
    assert r4.status_code == 200
    assert r4.json().get("pieces_completed") == 10
