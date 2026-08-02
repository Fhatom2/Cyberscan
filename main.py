"""
CyberScan - Backend FastAPI
Servidor de API para scanner de vulnerabilidades educacional.
"""

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, HttpUrl
from typing import Optional
import time
import json

from scanner import VulnerabilityScanner

app = FastAPI(
    title="CyberScan API",
    description="API educacional para análise de vulnerabilidades web",
    version="1.0.0",
)

# CORS para permitir comunicação frontend-backend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Servir arquivos estáticos (frontend)
app.mount("/static", StaticFiles(directory="static"), name="static")


class ScanRequest(BaseModel):
    url: str
    accept_terms: bool = False


class ScanResponse(BaseModel):
    target: str
    domain: str
    scan_date: str
    total_checks: int
    summary: dict
    results: list
    scan_duration: float
    error: Optional[str] = None


@app.get("/", response_class=HTMLResponse)
async def root():
    """Serve o frontend."""
    with open("static/index.html", "r", encoding="utf-8") as f:
        return f.read()


@app.post("/api/scan", response_model=ScanResponse)
async def scan_website(request: ScanRequest):
    """
    Executa scan de vulnerabilidades em um site.
    Requer aceitação dos termos de uso.
    """
    if not request.accept_terms:
        raise HTTPException(
            status_code=403,
            detail="Você deve aceitar os termos de uso para realizar o scan."
        )

    url = request.url
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    start_time = time.time()

    try:
        scanner = VulnerabilityScanner(url)
        result = scanner.run_full_scan()
        result["scan_duration"] = round(time.time() - start_time, 2)
        result["error"] = None
        return result

    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Erro durante o scan: {str(e)}"
        )


@app.get("/api/health")
async def health_check():
    """Endpoint de health check."""
    return {"status": "ok", "service": "cyberscan"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
