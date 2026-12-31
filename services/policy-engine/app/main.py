import os
from typing import Any

import psycopg
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from psycopg import OperationalError

app = FastAPI(
    title="Zero Trust Policy Engine",
    description="Evaluates access requests for the Zero Trust testbed",
    version="0.1.0"
)


class AccessRequest(BaseModel):
    identity: str
    tool: str
    method: str
    resource: str
    scope: str
    parameters: dict[str, Any] = Field(default_factory=dict)


def get_connection():
    return psycopg.connect(
        host=os.getenv("DB_HOST", "postgres.data-plane.svc.cluster.local"),
        port=os.getenv("DB_PORT", "5432"),
        dbname=os.getenv("DB_NAME", "zerotrust"),
        user=os.getenv("DB_USER", "zt_app"),
        password=os.getenv("DB_PASSWORD")
    )


def evaluate_policy(request: AccessRequest):
    # Initial deterministic policy.
    # The agent can read only its own records.

    if request.identity != "agent-001":
        return "DENY", "Unknown agent identity"

    if request.tool != "records.read":
        return "DENY", "Tool is not permitted"

    if request.method.upper() != "GET":
        return "DENY", "HTTP method is not permitted"

    if request.resource != "records":
        return "DENY", "Resource is not permitted"

    if request.scope != "own":
        return "DENY", "Requested scope is not permitted"

    requested_owner = request.parameters.get("owner_id")

    if requested_owner != request.identity:
        return "DENY", "Agent cannot access another owner's records"

    return "ALLOW", "Request matches the initial data-plane read policy"


@app.get("/")
def home():
    return {
        "service": "policy-engine",
        "message": "Zero Trust Policy Engine is running"
    }


@app.get("/health")
def health():
    return {"status": "healthy", "service": "policy-engine"}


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
        raise HTTPException(status_code=503, detail="Database connection failed")


@app.post("/evaluate")
def evaluate(request: AccessRequest):
    decision, reason = evaluate_policy(request)

    try:
        with get_connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """
                    INSERT INTO audit_events
                    (subject, tool, method, resource, scope, decision, reason)
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        request.identity,
                        request.tool,
                        request.method.upper(),
                        request.resource,
                        request.scope,
                        decision,
                        reason
                    )
                )

    except OperationalError:
        # Fail closed: do not issue an authorization decision
        # if the audit record cannot be persisted.
        raise HTTPException(
            status_code=503,
            detail="Policy evaluation unavailable: audit database failed"
        )

    return {
        "decision": decision,
        "identity": request.identity,
        "resource": request.resource,
        "reason": reason,
        "policy_version": "initial-1"
    }
