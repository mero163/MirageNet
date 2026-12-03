"""Deployment entrypoint (Vercel looks for `app` in a root-level app.py).

Locally you can also run: python -m uvicorn app:app --reload
"""

from backend.app import app

__all__ = ["app"]
