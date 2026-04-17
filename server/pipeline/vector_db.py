# pipeline/vector_db.py
# Chroma HTTP client — talks to the Chroma Docker container via plain httpx.
#
# NOTE on embeddings: Chroma 0.5.0 server does NOT embed text server-side.
# The /query endpoint requires pre-computed float vectors (query_embeddings),
# not raw text. The Python chromadb client handled embedding locally using
# sentence-transformers before sending vectors to the server.
#
# For this pipeline we store function snippets in Chroma for future use
# but disable similarity search until a local embedding model is integrated.
# All vulnerability discovery runs via Neo4j graph traversal instead.

from __future__ import annotations

import hashlib
import json
import sys
import os
from typing import Any

import httpx

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from config.settings import chroma_cfg


class VectorDB:
    """
    Chroma HTTP wrapper — no chromadb Python package required.
    Communicates directly with the Chroma 0.5.x Docker container REST API.
    Similarity search is stubbed until a local embedding model is wired in.
    """

    def __init__(self):
        self._base = chroma_cfg.base_url.rstrip("/") + "/api/v1"
        self._client = httpx.Client(timeout=30.0)
        self._func_col_id: str | None = None
        self._seed_col_id: str | None = None
        self._func_col_id = self._get_or_create_collection(
            chroma_cfg.collection_functions
        )
        self._seed_col_id = self._get_or_create_collection(chroma_cfg.collection_seeds)

    # ── Internal helpers ──────────────────────────────────────────────────

    def _get_or_create_collection(self, name: str) -> str:
        """Return the collection UUID, creating it if it doesn't exist."""
        r = self._client.get(f"{self._base}/collections/{name}")
        if r.status_code == 200:
            return r.json()["id"]
        r = self._client.post(
            f"{self._base}/collections",
            json={
                "name": name,
                "metadata": {"hnsw:space": "cosine"},
                "get_or_create": True,
            },
        )
        r.raise_for_status()
        return r.json()["id"]

    def _upsert(
        self, col_id: str, ids: list[str], documents: list[str], metadatas: list[dict]
    ) -> None:
        r = self._client.post(
            f"{self._base}/collections/{col_id}/upsert",
            json={"ids": ids, "documents": documents, "metadatas": metadatas},
            timeout=120.0,
        )
        r.raise_for_status()

    def _count(self, col_id: str) -> int:
        r = self._client.get(f"{self._base}/collections/{col_id}/count")
        return int(r.text) if r.status_code == 200 else 0

    # ── Public API ────────────────────────────────────────────────────────

    def verify(self) -> bool:
        try:
            r = self._client.get(f"{self._base}/heartbeat", timeout=5.0)
            return r.status_code == 200
        except Exception:
            return False

    # ── Function embeddings ───────────────────────────────────────────────

    def add_function(
        self,
        app_id: str,
        method_id: str,
        source_code: str,
        metadata: dict | None = None,
    ) -> None:
        """Store a function body snippet (for future embedding search)."""
        doc_id = hashlib.sha256(f"{app_id}::{method_id}".encode()).hexdigest()
        meta: dict = {"app_id": app_id, "method_id": method_id}
        if metadata:
            meta.update(metadata)
        self._upsert(
            self._func_col_id,  # type: ignore
            ids=[doc_id],
            documents=[source_code],
            metadatas=[meta],
        )

    def add_functions_batch(
        self,
        app_id: str,
        items: list[tuple[str, str]],
        metadata_extra: dict | None = None,
    ) -> int:
        """Batch upsert (method_id, source_code) pairs — single HTTP call."""
        if not items:
            return 0
        ids, documents, metadatas = [], [], []
        for method_id, source_code in items:
            doc_id = hashlib.sha256(f"{app_id}::{method_id}".encode()).hexdigest()
            meta: dict = {"app_id": app_id, "method_id": method_id}
            if metadata_extra:
                meta.update(metadata_extra)
            ids.append(doc_id)
            documents.append(source_code)
            metadatas.append(meta)
        self._upsert(
            self._func_col_id,  # type: ignore
            ids=ids,
            documents=documents,
            metadatas=metadatas,
        )
        return len(ids)

    def find_similar_functions(
        self, query_code: str, n: int = 5, app_id: str | None = None
    ) -> list[dict]:
        """
        Semantic similarity search — returns empty list until a local
        embedding model (e.g. sentence-transformers) is integrated.
        Chroma 0.5.0 server requires pre-computed float vectors, not text.
        """
        return []

    # ── Fuzz seed corpus ──────────────────────────────────────────────────

    def add_seed(
        self, seed_id: str, seed_text: str, target_method: str = "", vuln_type: str = ""
    ) -> None:
        self._upsert(
            self._seed_col_id,  # type: ignore
            ids=[seed_id],
            documents=[seed_text],
            metadatas=[{"target_method": target_method, "vuln_type": vuln_type}],
        )

    def find_similar_seeds(self, seed_text: str, n: int = 5) -> list[dict]:
        """Stubbed — same embedding limitation as find_similar_functions."""
        return []

    def stats(self) -> dict[str, int]:
        return {
            "function_embeddings": self._count(self._func_col_id),  # type: ignore
            "fuzz_seeds": self._count(self._seed_col_id),  # type: ignore
        }

    def close(self):
        self._client.close()
