from __future__ import annotations

from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT.parent
SECRET_MARKERS = (
    "BEGIN PRIVATE KEY",
    "BEGIN RSA PRIVATE KEY",
    "sk_live_",
    "ghp_",
    "xoxb-",
    "AKIA",
)


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def test_dockerfile_is_multistage_nonroot_and_healthchecked():
    dockerfile = _read(ROOT / "Dockerfile")
    assert "AS builder" in dockerfile
    assert "AS runtime" in dockerfile
    assert "USER deskpilot" in dockerfile
    assert "HEALTHCHECK" in dockerfile
    assert "/healthz" in dockerfile
    assert "useradd --system --uid 10001" in dockerfile
    assert (ROOT / ".dockerignore").is_file()
    assert (REPO / ".dockerignore").is_file()
    entrypoint = _read(ROOT / "packaging" / "entrypoint.sh")
    assert "deskpilot serve-pilot" in entrypoint
    assert "127.0.0.1" in entrypoint


def test_compose_and_cloud_templates_use_placeholder_env_only():
    files = [
        ROOT / "docker-compose.yml",
        ROOT / "deploy" / "fly.toml.example",
        ROOT / "deploy" / "cloudflare-worker.example.js",
        ROOT / "deploy" / "wrangler.toml.example",
        ROOT / "deploy" / "cloudflared.example.yml",
        ROOT / ".env.example",
        ROOT / "docs" / "CLOUD_PILOT_DEPLOYMENT.md",
        ROOT / "docs" / "COMMERCIAL_ENTITLEMENTS.md",
        ROOT / "config" / "plans.example.json",
        ROOT / "config" / "entitlements.example.json",
    ]
    for path in files:
        text = _read(path)
        for marker in SECRET_MARKERS:
            assert marker not in text, f"{path} contains {marker}"
        assert (
            "replace-with-" in text
            or "DESKPILOT_" in text
            or path.name.endswith(".md")
            or path.name.endswith(".json")
        )
        assert "$29" not in text
        assert "$99" not in text
        assert "$199" not in text

    compose = _read(ROOT / "docker-compose.yml")
    assert "DESKPILOT_GOOGLE_CLIENT_SECRET" in compose
    assert "dockerfile: deskpilot/Dockerfile" in compose
    fly = _read(ROOT / "deploy" / "fly.toml.example")
    assert "deskpilot/Dockerfile" in fly
    assert "/healthz" in fly
    worker = _read(ROOT / "deploy" / "cloudflare-worker.example.js")
    assert "DESKPILOT_ORIGIN_URL" in worker
