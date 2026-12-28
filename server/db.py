"""SQLAlchemy models. SQLite WAL, foreign keys and versioned migration ledger."""
from contextlib import contextmanager
from sqlalchemy import Boolean, Column, Float, ForeignKey, Integer, String, Text, create_engine, event, text
from sqlalchemy.orm import declarative_base, sessionmaker
from sqlalchemy.pool import StaticPool

Base = declarative_base()


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    username = Column(String(100), unique=True, nullable=False)
    password = Column(Text, nullable=False)
    role = Column(String, nullable=False, default="parent")
    child_id = Column(Integer, nullable=True)
    failed = Column(Integer, default=0, nullable=False)
    locked_until = Column(Float, default=0, nullable=False)


class LoginSession(Base):
    __tablename__ = "sessions"
    token_hash = Column(String, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    csrf_hash = Column(String, nullable=False)
    csrf_encrypted = Column(Text, nullable=False)
    expires = Column(Float, nullable=False)


class Child(Base):
    __tablename__ = "children"
    id = Column(Integer, primary_key=True)
    parent_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    name = Column(Text, nullable=False)
    status = Column(String, default="online")
    deleted_before = Column(Float, default=0, nullable=False)


class Device(Base):
    __tablename__ = "devices"
    id = Column(String, primary_key=True)
    child_id = Column(Integer, ForeignKey("children.id"), nullable=False, index=True)
    fingerprint_hash = Column(String, nullable=False)
    access_hash = Column(String, nullable=False, index=True)
    refresh_hash = Column(String, nullable=False)
    access_expires = Column(Float, nullable=False)
    refresh_expires = Column(Float, nullable=False)
    policy_key = Column(Text, nullable=False)
    revoked = Column(Boolean, default=False, nullable=False)
    purge_pending = Column(Boolean, default=False, nullable=False)
    last_seen = Column(Float, default=0, nullable=False)
    used_sec = Column(Float, default=0, nullable=False)
    used_date = Column(String, default="", nullable=False)


class Enrollment(Base):
    __tablename__ = "enrollments"
    code_hash = Column(String, primary_key=True)
    child_id = Column(Integer, ForeignKey("children.id"), nullable=False)
    expires = Column(Float, nullable=False)
    used = Column(Boolean, default=False, nullable=False)


class Policy(Base):
    __tablename__ = "policies"
    child_id = Column(Integer, ForeignKey("children.id"), primary_key=True)
    version = Column(Integer, default=1, nullable=False)
    payload = Column(Text, nullable=False)


class ActivityEvent(Base):
    # Exact F3 event fields. Batch receipts and operational metadata live elsewhere.
    __tablename__ = "events"
    ts = Column(String, primary_key=True)
    device_id = Column(String, ForeignKey("devices.id"), primary_key=True)
    child_id = Column(Integer, ForeignKey("children.id"), nullable=False, index=True)
    type = Column(String, primary_key=True)
    subject = Column(Text, primary_key=True)  # AES-GCM ciphertext
    duration_sec = Column(Float, nullable=False)
    policy_id = Column(Integer, nullable=False)


class Receipt(Base):
    __tablename__ = "batch_receipts"
    device_id = Column(String, ForeignKey("devices.id"), primary_key=True)
    batch_id = Column(String, primary_key=True)
    payload_hash = Column(String, nullable=False)
    created = Column(Float, nullable=False)


class RestrictedSite(Base):
    __tablename__ = "restricted_sites"
    id = Column(Integer, primary_key=True)
    parent_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    child_id = Column(Integer, ForeignKey("children.id"), nullable=True)
    domain = Column(String, nullable=False)
    category = Column(String, nullable=False, default="unclassified")


class Message(Base):
    __tablename__ = "messages"
    id = Column(Integer, primary_key=True)
    parent_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    child_id = Column(Integer, ForeignKey("children.id"), nullable=False)
    sender_id = Column(Integer, nullable=False)
    text = Column(Text, nullable=False)
    created = Column(Float, nullable=False)


class Audit(Base):
    __tablename__ = "audit"
    id = Column(Integer, primary_key=True)
    parent_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    child_id = Column(Integer, ForeignKey("children.id"), nullable=True)
    actor = Column(String, nullable=False)
    ts = Column(Float, nullable=False)
    ip = Column(String, nullable=False)
    action = Column(String, nullable=False)
    old = Column(Text, nullable=False)
    new = Column(Text, nullable=False)


class Command(Base):
    __tablename__ = "commands"
    id = Column(String, primary_key=True)
    device_id = Column(String, ForeignKey("devices.id"), nullable=False, index=True)
    kind = Column(String, nullable=False)
    data = Column(Text, nullable=False)
    created = Column(Float, nullable=False)
    acknowledged = Column(Boolean, default=False, nullable=False)


class ExtraRequest(Base):
    __tablename__ = "requests"
    id = Column(Integer, primary_key=True)
    child_id = Column(Integer, ForeignKey("children.id"), nullable=False)
    created = Column(Float, nullable=False)
    status = Column(String, default="pending", nullable=False)


class Database:
    def __init__(self, url):
        options = {"connect_args": {"check_same_thread": False}}
        if url.endswith(":memory:"):
            options["poolclass"] = StaticPool
        self.engine = create_engine(url, **options)

        @event.listens_for(self.engine, "connect")
        def pragmas(connection, _):
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA busy_timeout=5000")
            connection.execute("PRAGMA secure_delete=ON")

        self.factory = sessionmaker(self.engine, expire_on_commit=False)
        Base.metadata.create_all(self.engine)
        with self.engine.begin() as conn:
            conn.execute(text("CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY)"))
            conn.execute(text("INSERT OR IGNORE INTO schema_migrations VALUES (1)"))

    @contextmanager
    def session(self):
        with self.factory() as db:
            try:
                yield db
                db.commit()
            except Exception:
                db.rollback()
                raise

    def cleanup(self, now):
        cutoff = now - 90 * 86400
        from datetime import datetime, timezone
        cutoff_iso = datetime.fromtimestamp(cutoff, timezone.utc).isoformat()
        with self.session() as db:
            db.query(ActivityEvent).filter(ActivityEvent.ts < cutoff_iso).delete()
            for cls in (Message, Audit, ExtraRequest, Receipt):
                column = cls.ts if cls is Audit else cls.created
                db.query(cls).filter(column < cutoff).delete()
            # A deletion fence must outlive ordinary telemetry retention. Otherwise a
            # device offline for >90 days could reconnect without a purge instruction.
            db.query(Command).filter(Command.created < cutoff,
                                     (Command.kind != "purge") | Command.acknowledged.is_(True)).delete()
            db.query(LoginSession).filter(LoginSession.expires < now).delete()
            db.query(Enrollment).filter(Enrollment.expires < now).delete()
        with self.engine.begin() as conn:
            conn.execute(text("PRAGMA wal_checkpoint(TRUNCATE)"))
