from importlib.metadata import version

from fastapi.testclient import TestClient

from aisecops_interceptor import __version__
from aisecops_interceptor.api.main import app


def test_package_and_api_versions_match() -> None:
    assert version("aisecops-interceptor") == __version__
    response = TestClient(app).get("/openapi.json")
    assert response.status_code == 200
    assert response.json()["info"]["version"] == __version__
