from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.db import Base
from app.models import User, UserRole, Evidence, CustodyEvent
from app.custody import append_custody_event, verify_custody_chain


def test_append_custody_event_persists_sequential_hash_links():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    with Session() as db:
        user = User(email="holder@example.test", password_hash="test-hash", role=UserRole.analyst)
        db.add(user)
        db.flush()
        evidence = Evidence(
            case_reference="CASE-001", filename="sample.txt",
            media_type="text/plain", byte_size=4, sha256="a" * 64,
            storage_key="evidence-object-1", uploaded_by=user.id,
            current_custodian_id=user.id,
        )
        db.add(evidence)
        db.flush()
        first = append_custody_event(
            db, evidence_id=evidence.id, action="EVIDENCE_INGESTED",
            actor_id=user.id, to_custodian_id=user.id,
            detail={"sha256": "a" * 64},
        )
        second = append_custody_event(
            db, evidence_id=evidence.id, action="INTEGRITY_VERIFIED",
            actor_id=user.id, from_custodian_id=user.id,
            to_custodian_id=user.id, detail={"integrity": "VERIFIED"},
        )
        db.commit()
        events = list(db.scalars(select(CustodyEvent).order_by(CustodyEvent.sequence_number)))
        result = verify_custody_chain(events)
        assert first.sequence_number == 1
        assert second.sequence_number == 2
        assert second.previous_hash == first.event_hash
        assert result["valid"] is True
        assert result["checked_events"] == 2
    Base.metadata.drop_all(engine)
    engine.dispose()
