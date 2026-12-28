from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from app.main import get_item, require_writer
from app.models import UserRole


class FakeDB:
    def __init__(self, evidence):
        self.evidence = evidence

    def get(self, model, evidence_id):
        return self.evidence if self.evidence and self.evidence.id == evidence_id else None


@pytest.fixture
def evidence():
    return SimpleNamespace(id="evidence-1", uploaded_by="owner-1", current_custodian_id="owner-1")


def test_uploader_can_access_own_evidence(evidence):
    user = SimpleNamespace(id="owner-1", role=UserRole.analyst)
    assert get_item("evidence-1", FakeDB(evidence), user) is evidence


def test_other_user_cannot_access_evidence(evidence):
    user = SimpleNamespace(id="intruder-1", role=UserRole.analyst)
    with pytest.raises(HTTPException) as exc:
        get_item("evidence-1", FakeDB(evidence), user)
    assert exc.value.status_code == 404


def test_administrator_can_access_evidence_across_users(evidence):
    admin = SimpleNamespace(id="admin-1", role=UserRole.admin)
    assert get_item("evidence-1", FakeDB(evidence), admin) is evidence


def test_missing_evidence_returns_not_found():
    user = SimpleNamespace(id="owner-1", role=UserRole.analyst)
    with pytest.raises(HTTPException) as exc:
        get_item("missing", FakeDB(None), user)
    assert exc.value.status_code == 404


def test_read_only_viewer_cannot_modify_evidence_or_custody(evidence):
    from app.main import require_writer
    viewer = SimpleNamespace(id="viewer-1", role=UserRole.viewer)
    with pytest.raises(HTTPException) as exc:
        require_writer(viewer)
    assert exc.value.status_code == 403


def test_analyst_can_modify_evidence(evidence):
    analyst = SimpleNamespace(id="analyst-1", role=UserRole.analyst)
    assert require_writer(analyst) is None
