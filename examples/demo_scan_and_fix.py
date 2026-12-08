"""Minimal end-to-end example demonstrating drift detection and 3-strike verified patching."""

from __future__ import annotations

from specdrift import SpecDriftEngine, VerifiedPatchCompiler

CODE = '''
from fastapi import FastAPI

app = FastAPI()

@app.get("/v1/health")
def health() -> dict[str, str]:
    return {"status": "ok"}

@app.get("/v1/users/{user_id}")
def get_user(user_id: str, include_roles: bool = False) -> dict[str, str]:
    return {"id": user_id}
'''

STALE_OPENAPI = {
    "openapi": "3.1.0",
    "info": {"title": "Users API", "version": "1.0.0"},
    "paths": {"/legacy/users": {"get": {"responses": {"200": {"description": "old"}}}}},
}


def main() -> None:
    engine = SpecDriftEngine()
    report = engine.scan(code=CODE, filename="users_api.py", openapi_doc=STALE_OPENAPI)
    print(f"Initial drift_score={report.drift_score}, findings={len(report.findings)}")

    patch = VerifiedPatchCompiler(engine=engine).compile_and_verify(
        code=CODE,
        filename="users_api.py",
        openapi_doc=STALE_OPENAPI,
    )
    print(f"Patch verdict={patch.verdict.value}, residual_drift={patch.residual_drift_count}")


if __name__ == "__main__":
    main()
