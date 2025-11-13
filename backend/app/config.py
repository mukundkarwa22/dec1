
from dotenv import load_dotenv
import os
from pathlib import Path
from datetime import timedelta

ROOT = Path(__file__).resolve().parents[2]
ENV_PATH = ROOT / ".env"
load_dotenv(dotenv_path=str(ENV_PATH))

MONGO_URL = os.environ.get("MONGO_URL", "mongodb://localhost:27017/decoflow")
SECRET_KEY = os.environ.get("SECRET_KEY", "replace_me")
CORS_ORIGINS = os.environ.get("CORS_ORIGINS", "http://localhost:3000").split(',')
JWT_EXP_MINUTES = int(os.environ.get("JWT_EXP_MINUTES", "15"))
REFRESH_TOKEN_DAYS = int(os.environ.get("REFRESH_TOKEN_DAYS", "7"))
COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
