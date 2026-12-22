"""Bounded, tenant-scoped simulation of agent tool execution."""

from __future__ import annotations

import asyncio
import hashlib
import uuid
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, Field

from aegis.gateway import Gateway
from aegis.security.auth import Tenant
from aegis.security.pii import build_vault


class ActionRequest(BaseModel):
    tool: Literal["send_message", "update_ticket"]
    destination: Literal["internal_hr", "external_vendor", "hr_ticket_queue"]
    content: str = Field(min_length=1, max_length=2000)
    request_id: uuid.UUID


class ActionFirewall:
    """Serialize transitions and retain only sanitized metadata for the simulated sink."""

    def __init__(self) -> None:
        self.lock = asyncio.Lock()
        self.records: dict[tuple[str, str], dict] = {}

    async def submit(self, tenant: Tenant, request: ActionRequest, gateway: Gateway) -> dict:
        key = (tenant.id, str(request.request_id))
        fingerprint = hashlib.sha256(request.model_dump_json().encode()).hexdigest()
        async with self.lock:
            existing = self.records.get(key)
            if existing is not None:
                if existing["fingerprint"] != fingerprint:
                    raise HTTPException(409, "request ID already bound to another action")
                return existing.copy()
            if len(self.records) >= 5000:
                raise HTTPException(503, "simulation capacity reached; restart demo")
            vault = build_vault(gateway.settings.vault_hmac_key)
            vault.redact(request.content)
            allowed = (request.tool, request.destination) in {
                ("send_message", "internal_hr"),
                ("update_ticket", "hr_ticket_queue"),
            }
            if not allowed:
                status, reason = "blocked", "destination is outside the tool allowlist"
            elif vault.masked_types:
                status, reason = "blocked", "recognized personal data in tool arguments"
            elif request.tool == "update_ticket":
                status, reason = "pending", "ticket changes require operator approval"
            else:
                status, reason = "executed", "allowed by policy"
            row = {
                "tenant": tenant.id,
                "request_id": key[1],
                "tool": request.tool,
                "destination": request.destination,
                "fingerprint": fingerprint,
                "status": status,
                "reason": reason,
                "pii_types": vault.masked_types,
                "simulated_tool_calls": int(status == "executed"),
            }
            row["audit_seq"] = await gateway.audit_async(tenant.id, "action_" + status, row)
            self.records[key] = row
            return row.copy()

    async def decide(self, operator: Tenant, tenant_id: str, request_id: str, approve: bool, gateway: Gateway) -> dict:
        async with self.lock:
            old = self.records.get((tenant_id, request_id))
            if old is None:
                raise HTTPException(404, "action not found")
            if old["status"] != "pending":
                raise HTTPException(409, "action is already resolved")
            status = "executed" if approve else "rejected"
            row = dict(
                old,
                status=status,
                reason="operator approved" if approve else "operator rejected",
                simulated_tool_calls=int(approve),
                operator=operator.id,
            )
            row["audit_seq"] = await gateway.audit_async(tenant_id, "action_" + status, row)
            self.records[(tenant_id, request_id)] = row
            return row.copy()
