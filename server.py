"""Entry point: `python server.py` or `uvicorn proxy.main:app`."""

from proxy.main import app

__all__ = ["app"]

if __name__ == "__main__":
    import uvicorn

    uvicorn.run("proxy.main:app", host="0.0.0.0", port=8000, log_level="info")
