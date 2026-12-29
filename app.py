import base64
import os
import secrets
import time
from collections import deque
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, PlainTextResponse

from connectors import run_search

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent
APP_USER = os.getenv("APP_USER", "admin")
APP_PASSWORD = os.getenv("APP_PASSWORD", "")
ON_RENDER = bool(os.getenv("RENDER"))

# Limite global: protege a instância contra abuso
RATE_LIMIT, RATE_WINDOW = 20, 60
_hits: deque = deque()

app = FastAPI(title="OSINT Mobile", docs_url=None, redoc_url=None, openapi_url=None)


def _authorized(header: str) -> bool:
    try:
        scheme, token = header.split(" ", 1)
        if scheme.lower() != "basic":
            return False
        user, password = base64.b64decode(token).decode("utf-8").split(":", 1)
    except (ValueError, UnicodeDecodeError):
        return False
    ok_user = secrets.compare_digest(user.encode(), APP_USER.encode())
    ok_pass = secrets.compare_digest(password.encode(), APP_PASSWORD.encode())
    return ok_user and ok_pass


@app.middleware("http")
async def require_login(request: Request, call_next):
    if request.url.path == "/healthz":
        return await call_next(request)
    if not APP_PASSWORD:
        if ON_RENDER:  # nunca fica aberto na internet por esquecimento
            return PlainTextResponse("Defina APP_PASSWORD em Environment no Render.", 503)
    elif not _authorized(request.headers.get("authorization", "")):
        return PlainTextResponse(
            "Login necessário", 401, {"WWW-Authenticate": 'Basic realm="OSINT Mobile"'}
        )
    return await call_next(request)


@app.get("/healthz")
def healthz():
    return {"ok": True}


@app.get("/")
def index():
    return FileResponse(BASE_DIR / "templates" / "index.html")


@app.get("/api/search")
async def search(q: str = Query(..., min_length=2, max_length=200)):
    now = time.monotonic()
    while _hits and now - _hits[0] > RATE_WINDOW:
        _hits.popleft()
    if len(_hits) >= RATE_LIMIT:
        raise HTTPException(429, "Muitas buscas. Aguarde um minuto.")
    _hits.append(now)

    q = q.strip()
    if len(q) < 2:
        raise HTTPException(422, "Digite pelo menos 2 caracteres.")
    return await run_search(q)


if __name__ == "__main__":
    import uvicorn

    # Sem senha, escuta só no próprio aparelho
    host = "0.0.0.0" if APP_PASSWORD else "127.0.0.1"
    uvicorn.run(app, host=host, port=int(os.getenv("PORT", "8000")))
