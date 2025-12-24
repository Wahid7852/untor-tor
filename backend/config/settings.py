from pydantic_settings import BaseSettings
from typing import List
import os

class Settings(BaseSettings):
    HOST: str = '0.0.0.0'
    PORT: int = 8000
    DEBUG: bool = True
    SQL_ECHO: bool = True
    CORS_ORIGINS: List[str]
    DATABASE_URL: str
    REDIS_URL: str

    UPSTASH_REDIS_REST_URL: str = ''
    UPSTASH_REDIS_REST_TOKEN: str = ''
    STORAGE_TYPE: str = 'local'
    STORAGE_BUCKET: str = 'uploads'
    SUPABASE_URL: str = ''
    SUPABASE_KEY: str = ''
    AWS_ACCESS_KEY_ID: str = ''
    AWS_SECRET_ACCESS_KEY: str = ''
    AWS_REGION: str = 'us-east-1'
    AWS_S3_BUCKET: str = ''
    TOR_CONSENSUS_URL: str = 'https://collector.torproject.org/recent/relay-descriptors/consensus'
    ONIONOO_URL: str = 'https://onionoo.torproject.org'
    TOR_REFRESH_INTERVAL: int = 21600
    ENABLE_BACKGROUND_REFRESH: bool = True
    ML_MODEL_PATH: str = 'models/tor_classifier.pkl'
    ML_FEATURE_COUNT: int = 20
    DTW_WINDOW_SIZE: int = 10
    MIN_CORRELATION_SCORE: float = 0.3
    MAX_CANDIDATE_EXITS: int = 30
    FAST_MAX_CANDIDATE_EXITS: int = 10
    MAX_CIRCUIT_PATHS: int = 1000
    MAX_MIDDLE_CANDIDATES: int = 50
    MAX_MIDDLE_HOPS: int = 3
    MAX_MIDDLE_POOL: int = 30
    TOR_COLLECT_VERBOSE: bool = False
    TOR_COLLECT_BATCH_SIZE: int = 200
    TOR_COLLECT_DB_BATCH_TIMEOUT: float = 180.0
    TOR_COLLECT_STORE_TIMEOUT: int = 1800
    MONTE_CARLO_SAMPLES: int = 10000
    FAST_MONTE_CARLO_SAMPLES: int = 500
    BAYESIAN_ALPHA: float = 1.0
    BAYESIAN_BETA: float = 1.0
    MAX_UPLOAD_SIZE: int = 1024 * 1024 * 1024
    UPLOAD_DIR: str = 'uploads'
    ENCRYPTION_KEY_FILE: str = 'encryption.key'
    SECRET_KEY: str = 'change-this-in-production-use-secrets-manager'
    CONSENSUS_CACHE_TTL: int = 3600
    RELAY_CACHE_TTL: int = 1800
    FLOWS_CACHE_TTL: int = 60
    ANALYSIS_CACHE_TTL: int = 120
    GUARDS_CACHE_TTL: int = 120
    MAP_CACHE_TTL: int = 1800
    EXITS_CACHE_TTL: int = 120
    GEOIP_ASN_DB_PATH: str = ''
    GEOIP_CITY_DB_PATH: str = ''

    class Config:
        env_file = '.env'
        case_sensitive = True

settings = Settings()
os.makedirs(settings.UPLOAD_DIR, exist_ok=True)
