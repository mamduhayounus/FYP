import os

import psycopg
from fastapi import FastAPI, Header, HTTPException
from psycopg import OperationalError

app = FastAPI(
    title="Zero Trust Records Service",
    description="Data-plane service for synthetic records",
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


def authorize_read(identity: str, owner_id: str):
    if identity != "agent-001":
        raise HTTPException(
            status_code=403,
            detail="Unknown workload identity"
        )

    if owner_id != identity:
        raise HTTPException(
            status_code=403,
            detail="Downstream authorization denied"
        )


@app.get("/")
def home():
    return {
        "service": "records-service",
        "message": "Data-plane Records Service is running"
    }


@app.get("/health")
def health():
    return {
        "status": "healthy",
        "service": "records-service"
    }


@app.get("/records")
def read_records(
    owner_id: str,
    x_agent_identity: str = Header(default="")
):
    authorize_read(x_agent_identity, owner_id)

    try:
        with get_connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """
                    SELECT id, owner_id, title, content, created_at
                    FROM records
                    WHERE owner_id = %s
                    ORDER BY id
                    """,
                    (owner_id,)
                )
                rows = cursor.fetchall()

        return {
            "identity": x_agent_identity,
            "count": len(rows),
            "records": [
                {
                    "id": row[0],
                    "owner_id": row[1],
                    "title": row[2],
                    "content": row[3],
                    "created_at": row[4].isoformat()
                }
                for row in rows
            ]
        }

    except OperationalError:
        raise HTTPException(
            status_code=503,
            detail="Database connection failed"
        )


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
