from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.audit import append_audit_event, verify_audit_ledger
from app.db import Base
from app.models import AuditEvent


def test_audit_events_form_a_verifiable_hash_chain():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()

    append_audit_event(session, None, "test.created", "test", "one", {"value": 1})
    append_audit_event(session, None, "test.updated", "test", "one", {"value": 2})
    session.commit()

    events = list(session.scalars(select(AuditEvent).order_by(AuditEvent.created_at.asc())))
    assert verify_audit_ledger(events)["valid"]

    events[0].detail = '{"value": 999}'
    assert verify_audit_ledger(events)["reason"] == "event_hash_mismatch"
