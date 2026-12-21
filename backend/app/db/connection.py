import os
import psycopg2
from psycopg2.extras import RealDictCursor
from dotenv import load_dotenv

load_dotenv()

def get_db_conn():
    return psycopg2.connect(
        host="127.0.0.1",
        port=5432,
        dbname=os.getenv("POSTGRES_DB", "kaaval_intel"),
        user=os.getenv("POSTGRES_USER", "kaaval_admin"),
        password=os.getenv("POSTGRES_PASSWORD", "kaaval_local_dev_2026"),
        cursor_factory=RealDictCursor,
    )