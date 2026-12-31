import os

import psycopg
from fastapi import FastAPI, HTTPException
from psycopg import OperationalError

app = FastAPI(
    title="Zero Trust API Gateway",
    description="API Gateway for the Zero Trust Security System",
    version="0.1.0"
)


@app.get("/")
def home():
    return {
        "message": "Zero Trust API Gateway is running",
        "service": "gateway"
    }


@app.get("/health")
def health():
    return {
        "status": "healthy",
        "service": "gateway"
    }


@app.get("/health/db")
def database_health():
    try:
        connection = psycopg.connect(
            host=os.getenv("DB_HOST", "postgres.data-plane.svc.cluster.local"),
            port=os.getenv("DB_PORT", "5432"),
            dbname=os.getenv("DB_NAME", "zerotrust"),
            user=os.getenv("DB_USER", "zt_app"),
            password=os.getenv("DB_PASSWORD")
        )

        with connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT current_database(), current_user")
                result = cursor.fetchone()

        connection.close()

        return {
            "status": "connected",
            "database": result[0],
            "user": result[1]
        }

    except OperationalError:
        raise HTTPException(
            status_code=503,
            detail="Database connection failed"
        )
