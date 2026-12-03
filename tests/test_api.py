import pytest

from app import SECURITY_HEADERS, create_app, hash_password, verify_password

PW = "correct-horse-battery"


@pytest.fixture
def client():
    return create_app({"TESTING": True}).test_client()


def login(client, user="alice"):
    client.post("/register", json={"username": user, "password": PW})
    token = client.post("/login", json={"username": user, "password": PW}).get_json()["token"]
    return {"Authorization": f"Bearer {token}"}


def test_security_headers_present(client):
    r = client.get("/health")
    for k in SECURITY_HEADERS:
        assert k in r.headers


def test_password_hashing_roundtrip():
    h = hash_password(PW)
    assert PW not in h and verify_password(PW, h) and not verify_password("wrong-password!!", h)


def test_weak_password_rejected(client):
    assert client.post("/register", json={"username": "bob", "password": "short"}).status_code == 400


def test_duplicate_user_conflict(client):
    client.post("/register", json={"username": "carol", "password": PW})
    assert client.post("/register", json={"username": "carol", "password": PW}).status_code == 409


def test_notes_require_auth(client):
    assert client.get("/notes").status_code == 401
    assert client.get("/notes", headers={"Authorization": "Bearer forged"}).status_code == 401


def test_bad_login(client):
    client.post("/register", json={"username": "dave", "password": PW})
    assert client.post("/login", json={"username": "dave", "password": "nope-nope-nope"}).status_code == 401


def test_bola_prevented(client):
    a = login(client, "alice")
    b = login(client, "mallory")
    nid = client.post("/notes", json={"title": "secret", "body": "x"}, headers=a).get_json()["id"]
    assert client.get(f"/notes/{nid}", headers=a).status_code == 200
    assert client.get(f"/notes/{nid}", headers=b).status_code == 404


def test_sql_injection_payload_is_inert(client):
    h = login(client)
    payload = "x'); DROP TABLE notes; --"
    assert client.post("/notes", json={"title": payload, "body": ""}, headers=h).status_code == 201
    assert client.get("/notes", headers=h).get_json()[0]["title"] == payload


def test_input_length_validation(client):
    h = login(client)
    assert client.post("/notes", json={"title": "a" * 500}, headers=h).status_code == 400


def test_oversized_payload_rejected(client):
    h = login(client)
    assert client.post("/notes", data="x" * 20000, headers={**h, "Content-Type": "application/json"}).status_code == 413
