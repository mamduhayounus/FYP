import os
import psycopg
from fastapi import FastAPI, HTTPException
from psycopg import OperationalError

app = FastAPI(
    title="Zero Trust Mock Control Plane",
    description="Mock control-plane role resolution service",
    version="0.1.0"
)

def get_connection():
    return psycopg.connect(
        host=os.getenv("DB_HOST", "postgres.data-plane.svc.cluster.local"),
        port=os.getenv("DB_PORT", "5432"),
        dbname=os.getenv("DB_NAME", "zerotrust"),
        user=os.getenv("DB_USER", "zt_app"),
        password=os.getenv("DB_PASSWORD")
    )

@app.get("/")
def home():
    return {
        "service": "control-plane",
        "message": "Mock Control-Plane Service is running"
    }

@app.get("/health")
def health():
    return {
        "status": "healthy",
        "service": "control-plane"
    }

@app.get("/health/db")
def database_health():
    try:
        with get_connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT current_database()")
                database = cursor.fetchone()[0]

        return {
            "status": "connected",
            "database": database
        }

    except OperationalError:
        raise HTTPException(
            status_code=503,
            detail="Database connection failed"
        )

@app.get("/resolve-role/{user_id}")
def resolve_role(user_id: str):
    try:
        with get_connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """
                    SELECT user_id, role
                    FROM app_roles
                    WHERE user_id = %s
                    """,
                    (user_id,)
                )

                result = cursor.fetchone()

        if result is None:
            raise HTTPException(
                status_code=404,
                detail="User role not found"
            )

        return {
            "service": "control-plane",
            "user_id": result[0],
            "role": result[1],
            "source": "app_roles"
        }

    except OperationalError:
        raise HTTPException(
            status_code=503,
            detail="Role resolution database failure"
        )
