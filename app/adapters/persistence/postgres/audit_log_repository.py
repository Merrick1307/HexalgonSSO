import asyncpg
import json
from datetime import datetime, timezone
from typing import Any, List, Optional

from app.domain.entities.audit_log import AuditLog
from app.domain.ports.audit_log_repository import AuditLogRepositoryPort


class PostgresAuditLogRepository(AuditLogRepositoryPort):
    """PostgreSQL implementation of audit log repository."""
    
    def __init__(self):
        self.pool = None
    
    async def _get_pool(self) -> asyncpg.Pool:
        from app.adapters.persistence.postgres.db import get_pool
        if self.pool is None:
            self.pool = await get_pool()
        return self.pool
    
    def _row_to_audit_log(self, row: Any) -> AuditLog:
        """Convert database row to AuditLog entity."""
        return AuditLog(
            id=row['id'],
            event_type=row['event_type'],
            user_id=row['user_id'],
            client_id=row['client_id'],
            ip_address=row['ip_address'],
            user_agent=row['user_agent'],
            details=row['details'],
            created_at=row['created_at']
        )
    
    async def create(self, audit_log: AuditLog) -> AuditLog:
        pool = await self._get_pool()
        async with pool.acquire() as conn:
            await conn.execute("""
                INSERT INTO audit_logs (
                    id, event_type, user_id, client_id, ip_address, user_agent, details, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            """, (
                audit_log.id,
                audit_log.event_type,
                audit_log.user_id,
                audit_log.client_id,
                audit_log.ip_address,
                audit_log.user_agent,
                audit_log.details,
                audit_log.created_at
            ))
        return audit_log
    
    async def get_by_id(self, log_id: str) -> AuditLog | None:
        pool = await self._get_pool()
        async with pool.acquire() as conn:
            row = await conn.fetchrow("""
                SELECT * FROM audit_logs WHERE id = $1
            """, log_id)
            return self._row_to_audit_log(row) if row else None
    
    async def get_by_user(self, user_id: str, limit: int = 100) -> List[AuditLog]:
        pool = await self._get_pool()
        async with pool.acquire() as conn:
            rows = await conn.fetch("""
                SELECT * FROM audit_logs 
                WHERE user_id = $1 
                ORDER BY created_at DESC
                LIMIT $2
            """, user_id, limit)
            return [self._row_to_audit_log(row) for row in rows]
    
    async def get_by_client(self, client_id: str, limit: int = 100) -> List[AuditLog]:
        pool = await self._get_pool()
        async with pool.acquire() as conn:
            rows = await conn.fetch("""
                SELECT * FROM audit_logs 
                WHERE client_id = $1 
                ORDER BY created_at DESC
                LIMIT $2
            """, client_id, limit)
            return [self._row_to_audit_log(row) for row in rows]
    
    async def get_by_event_type(self, event_type: str, limit: int = 100) -> List[AuditLog]:
        pool = await self._get_pool()
        async with pool.acquire() as conn:
            rows = await conn.fetch("""
                SELECT * FROM audit_logs 
                WHERE event_type = $1 
                ORDER BY created_at DESC
                LIMIT $2
            """, event_type, limit)
            return [self._row_to_audit_log(row) for row in rows]
    
    async def search(self, 
                  user_id: Optional[str] = None,
                  client_id: Optional[str] = None,
                  event_type: Optional[str] = None,
                  start_date: Optional[datetime] = None,
                  end_date: Optional[datetime] = None,
                  limit: int = 100) -> List[AuditLog]:
        pool = await self._get_pool()
        async with pool.acquire() as conn:
            # Build WHERE clause
            conditions = []
            params = []
            param_count = 1
            
            if user_id:
                conditions.append(f"user_id = ${param_count}")
                params.append(user_id)
                param_count += 1
            
            if client_id:
                conditions.append(f"client_id = ${param_count}")
                params.append(client_id)
                param_count += 1
            
            if event_type:
                conditions.append(f"event_type = ${param_count}")
                params.append(event_type)
                param_count += 1
            
            if start_date:
                conditions.append(f"created_at >= ${param_count}")
                params.append(start_date)
                param_count += 1
            
            if end_date:
                conditions.append(f"created_at <= ${param_count}")
                params.append(end_date)
                param_count += 1
            
            where_clause = " AND ".join(conditions) if conditions else "1=1"
            params.append(limit)
            
            query = f"""
                SELECT * FROM audit_logs 
                WHERE {where_clause}
                ORDER BY created_at DESC
                LIMIT ${param_count}
            """
            
            rows = await conn.fetch(query, *params)
            return [self._row_to_audit_log(row) for row in rows]
    
    async def count(self,
                   user_id: Optional[str] = None,
                   client_id: Optional[str] = None,
                   event_type: Optional[str] = None,
                   start_date: Optional[datetime] = None,
                   end_date: Optional[datetime] = None) -> int:
        pool = await self._get_pool()
        async with pool.acquire() as conn:
            # Build WHERE clause
            conditions = []
            params = []
            param_count = 1
            
            if user_id:
                conditions.append(f"user_id = ${param_count}")
                params.append(user_id)
                param_count += 1
            
            if client_id:
                conditions.append(f"client_id = ${param_count}")
                params.append(client_id)
                param_count += 1
            
            if event_type:
                conditions.append(f"event_type = ${param_count}")
                params.append(event_type)
                param_count += 1
            
            if start_date:
                conditions.append(f"created_at >= ${param_count}")
                params.append(start_date)
                param_count += 1
            
            if end_date:
                conditions.append(f"created_at <= ${param_count}")
                params.append(end_date)
                param_count += 1
            
            where_clause = " AND ".join(conditions) if conditions else "1=1"
            
            query = f"""
                SELECT COUNT(*) as count FROM audit_logs 
                WHERE {where_clause}
            """
            
            row = await conn.fetchrow(query, *params)
            return row['count'] if row else 0
