"""ORM-модели SQLAlchemy 2.0. Импорт пакета регистрирует все таблицы в Base.metadata."""

from app.models.audit_log import AuditLog
from app.models.base import Base
from app.models.otp_code import OTPCode
from app.models.record import Record
from app.models.recovery_code import RecoveryCode
from app.models.user import User

__all__ = ["AuditLog", "Base", "OTPCode", "Record", "RecoveryCode", "User"]
