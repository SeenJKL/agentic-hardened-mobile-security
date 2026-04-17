# config/settings.py
# Central configuration — loaded by all pipeline modules.
# Override any value via environment variables (already set in docker-compose).

import os
from dataclasses import dataclass, field


@dataclass
class Neo4jConfig:
    uri: str = field(
        default_factory=lambda: os.getenv("NEO4J_URI", "bolt://localhost:7687")
    )
    user: str = field(default_factory=lambda: os.getenv("NEO4J_USER", "neo4j"))
    password: str = field(
        default_factory=lambda: os.getenv("NEO4J_PASSWORD", "vulnlab123")
    )


@dataclass
class ChromaConfig:
    host: str = field(default_factory=lambda: os.getenv("CHROMA_HOST", "localhost"))
    port: int = field(default_factory=lambda: int(os.getenv("CHROMA_PORT", "8002")))
    collection_functions: str = "function_embeddings"
    collection_seeds: str = "fuzz_seeds"

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"


@dataclass
class AnthropicConfig:
    api_key: str = field(default_factory=lambda: os.getenv("ANTHROPIC_API_KEY", ""))
    model_strong: str = "claude-sonnet-4-6"  # code analyst, correlation
    model_fast: str = "claude-haiku-4-5-20251001"  # runtime analyst, triage
    max_tokens: int = 4096


@dataclass
class PipelineConfig:
    # Data directories (relative to project root)
    data_dir: str = "data"
    apk_dir: str = "data/apks"
    trace_dir: str = "data/traces"
    crash_dir: str = "data/crashes"
    report_dir: str = "data/reports"

    # SQLite path for raw traces / crash logs
    sqlite_path: str = "data/pipeline.db"

    # Analysis settings
    max_call_depth: int = 10  # max hop depth for taint traversal
    min_severity: str = "LOW"  # filter findings below this level
    obfuscation_levels: list = field(
        default_factory=lambda: [
            "none",
            "rename",
            "string-encrypt",
            "control-flow",
            "packing",
        ]
    )


# Singleton instances — import these directly in modules
neo4j_cfg = Neo4jConfig()
chroma_cfg = ChromaConfig()
anthropic_cfg = AnthropicConfig()
pipeline_cfg = PipelineConfig()


@dataclass
class MobSFConfig:
    url: str = field(
        default_factory=lambda: os.getenv("MOBSF_URL", "http://localhost:8008")
    )
    api_key: str = field(
        default_factory=lambda: os.getenv(
            "MOBSF_API_KEY", "mobsfapikey1234567890abcdef"
        )
    )

    @property
    def headers(self) -> dict:
        return {"Authorization": self.api_key}


mobsf_cfg = MobSFConfig()
