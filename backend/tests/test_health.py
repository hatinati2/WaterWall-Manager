from fastapi.testclient import TestClient

from waterwall_manager.main import app

client = TestClient(app)


def test_health_endpoint_is_live() -> None:
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    assert response.json()["service"] == "waterwall-manager-api"
