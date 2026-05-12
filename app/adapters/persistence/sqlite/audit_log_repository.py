import json
import sqlite3
from datetime import datetime, timezone
from typing import Any, List, Optional

from app.domain.entities.audit_log import AuditLog
from app.domain.ports.audit_log_repository import AuditLogRepositoryPort


class SQLiteAuditLogRepository(AuditLogRepositoryPort):
    """SQLite implementation of audit log repository."""

    def _get_connection(self) -> sqlite3.Connection:
        from app.adapters.persistence.sqlite.db import get_conn
        return get_conn()
    
    def _row_to_audit_log(self, row: Any) -> AuditLog:
        """Convert database row to AuditLog entity."""
        return AuditLog(
            id=row['id'],
            event_type=row['event_type'],
            user_id=row['user_id'],
            client_id=row['client_id'],
            ip_address=row['ip_address'],
            user_agent=row['user_agent'],
            details=json.loads(row['details']) if row['details'] else None,
            created_at=datetime.fromtimestamp(row['created_at'], tz=timezone.utc)
        )
    
    async def create(self, audit_log: AuditLog) -> AuditLog:
        conn = self._get_connection()
        try:
            with conn:
                conn.execute("""
                    INSERT INTO audit_logs (
                        id, event_type, user_id, client_id, ip_address, user_agent, details, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    audit_log.id,
                    audit_log.event_type,
                    audit_log.user_id,
                    audit_log.client_id,
                    audit_log.ip_address,
                    audit_log.user_agent,
                    json.dumps(audit_log.details) if audit_log.details else None,
                    int(audit_log.created_at.timestamp())
                ))
            return audit_log
        finally:
            conn.close()
    
    async def get_by_id(self, log_id: str) -> AuditLog | None:
        conn = self._get_connection()
        try:
            row = conn.execute("""
                SELECT * FROM audit_logs WHERE id = ?
            """, (log_id,)).fetchone()
            return self._row_to_audit_log(row) if row else None
        finally:
            conn.close()
    
    async def get_by_user(self, user_id: str, limit: int = 100) -> List[AuditLog]:
        conn = self._get_connection()
        try:
            rows = conn.execute("""
                SELECT * FROM audit_logs 
                WHERE user_id = ? 
                ORDER BY created_at DESC
                LIMIT ?
            """, (user_id, limit)).fetchall()
            return [self._row_to_audit_log(row) for row in rows]
        finally:
            conn.close()
    
    async def get_by_client(self, client_id: str, limit: int = 100) -> List[AuditLog]:
        conn = self._get_connection()
        try:
            rows = conn.execute("""
                SELECT * FROM audit_logs 
                WHERE client_id = ? 
                ORDER BY created_at DESC
                LIMIT ?
            """, (client_id, limit)).fetchall()
            return [self._row_to_audit_log(row) for row in rows]
        finally:
            conn.close()
    
    async def get_by_event_type(self, event_type: str, limit: int = 100) -> List[AuditLog]:
        conn = self._get_connection()
        try:
            rows = conn.execute("""
                SELECT * FROM audit_logs 
                WHERE event_type = ? 
                ORDER BY created_at DESC
                LIMIT ?
            """, (event_type, limit)).fetchall()
            return [self._row_to_audit_log(row) for row in rows]
        finally:
            conn.close()
    
    async def search(self, 
                  user_id: Optional[str] = None,
                  client_id: Optional[str] = None,
                  event_type: Optional[str] = None,
                  start_date: Optional[datetime] = None,
                  end_date: Optional[datetime] = None,
                  limit: int = 100) -> List[AuditLog]:
        conn = self._get_connection()
        try:
            conditions = []
            params = []

            if user_id:
                conditions.append("user_id = ?")
                params.append(user_id)

            if client_id:
                conditions.append("client_id = ?")
                params.append(client_id)

            if event_type:
                conditions.append("event_type = ?")
                params.append(event_type)

            if start_date:
                conditions.append("created_at >= ?")
                params.append(int(start_date.timestamp()))

            if end_date:
                conditions.append("created_at <= ?")
                params.append(int(end_date.timestamp()))

            where_clause = " AND ".join(conditions) if conditions else "1=1"
            params.append(limit)

            rows = conn.execute(f"""
                SELECT * FROM audit_logs 
                WHERE {where_clause}
                ORDER BY created_at DESC
                LIMIT ?
            """, params).fetchall()

            return [self._row_to_audit_log(row) for row in rows]
        finally:
            conn.close()
    
    async def count(self,
                   user_id: Optional[str] = None,
                   client_id: Optional[str] = None,
                   event_type: Optional[str] = None,
                   start_date: Optional[datetime] = None,
                   end_date: Optional[datetime] = None) -> int:
        conn = self._get_connection()
        try:
            conditions = []
            params = []

            if user_id:
                conditions.append("user_id = ?")
                params.append(user_id)

            if client_id:
                conditions.append("client_id = ?")
                params.append(client_id)

            if event_type:
                conditions.append("event_type = ?")
                params.append(event_type)

            if start_date:
                conditions.append("created_at >= ?")
                params.append(int(start_date.timestamp()))

            if end_date:
                conditions.append("created_at <= ?")
                params.append(int(end_date.timestamp()))

            where_clause = " AND ".join(conditions) if conditions else "1=1"

            row = conn.execute(f"""
                SELECT COUNT(*) as count FROM audit_logs 
                WHERE {where_clause}
            """, params).fetchone()

            return row['count'] if row else 0
        finally:
            conn.close()
