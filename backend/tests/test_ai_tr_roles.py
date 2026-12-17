"""AI Triage & Remediation roles (Checkmarx One CX-3066) in user restrictions.

* The default roles a restriction removes are grouped by AI capability (Fusion,
  LLM settings, AI Triage, AI Remediation, AI T&R settings); the groups add up
  to the default, and the settings API serves them for the picker.
* ``manage-ai-triage-and-remediation`` is an AI role, not an admin role;
  ``ai-triage-and-remediation-manager`` (it also carries tenant parameters) is.
* A tenant that does not have the new roles yet is restricted as before: only
  the roles it has are removed, and they all come back.
* ``triage-with-ai`` (a role holding only create-ai-triage) is removed with the
  permission it carries; nothing is reported as kept through it.
* A list chosen by capability (AI Triage only) removes only that capability.
* Migration f4b8c2e6a1d9 moves a stored copy of the previous (Fusion and LLM)
  default to the new one, and nothing else.

Synthetic tenant data only (tests/fake_tenant.py).
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from alembic import command
from app.checkmarx import iam
from app.db.migrate import alembic_config
from app.models import CreditLimit, EnforcementAction
from app.models.enums import EnforcementStatus, EntityType, PeriodType
from app.services import evaluation, ingestion, org_sync, role_sources, settings_store
from tests.fake_tenant import FakeTenant, populated_tenant
from tests.test_fusion_ai_roles import (
    ACTOR,
    AUGUST,
    _migration_url,
    _read,
    _readings_in_august,  # noqa: F401  (autouse: readings in August)
    _stored,
    raise_budget,
)

AI_TR_ROLES = (
    "create-ai-triage",
    "triage-with-ai",
    "create-ai-remediation",
    "remediate-with-ai",
    "manage-ai-triage-and-remediation",
)
GROUPS = {key: names for key, _label, _about, names in iam.AI_ROLE_GROUPS}


def restrict_alice(db: Session, tenant: FakeTenant) -> tuple[CreditLimit, list[str]]:
    """Alice over a 5-credit user budget and restricted; her roles before."""
    client = tenant.client()
    org_sync.sync_org_model(db, client)
    ingestion.ingest_usage(db, client)
    db.commit()
    limit = CreditLimit(
        entity_type=EntityType.USER,
        entity_id="user-alice",
        entity_label="Alice Archer",
        credit_limit=5,
        period_type=PeriodType.MONTHLY,
        enforce=True,
        created_at=datetime(2026, 8, 1, tzinfo=UTC),
    )
    db.add(limit)
    db.commit()
    evaluation.evaluate_all(db, client=client, now=AUGUST, actor=ACTOR)
    db.commit()
    before = sorted(tenant.role_mappings["user-alice"])
    tenant.set_user_credits(name="Alice Archer", email="alice.archer@example.com", credits=20)
    ingestion.ingest_usage(db, client)
    db.commit()
    assert evaluation.evaluate_all(db, client=client, now=AUGUST, actor=ACTOR).enforced == 1
    db.commit()
    return limit, before


def alice_action(db: Session) -> EnforcementAction:
    db.expire_all()
    return db.scalars(
        select(EnforcementAction).where(EnforcementAction.target_id == "user-alice")
    ).one()


# ---------------------------------------------------------------- the catalogue


def test_the_capability_groups_add_up_to_the_default(db: Session) -> None:
    flattened = [name for names in GROUPS.values() for name in names]
    assert tuple(flattened) == iam.DEFAULT_AI_ROLE_NAMES
    assert len(set(flattened)) == len(flattened)  # no role in two groups
    assert set(AI_TR_ROLES) <= set(iam.DEFAULT_AI_ROLE_NAMES)
    assert GROUPS["ai_triage"] == ("create-ai-triage", "triage-with-ai")
    assert GROUPS["ai_remediation"] == ("create-ai-remediation", "remediate-with-ai")
    assert settings_store.ai_role_names(db) == iam.DEFAULT_AI_ROLE_NAMES
    # ai-triage-assist is the AI Assist system user's role: never on the list.
    assert not iam.NEVER_AI_ROLE_NAMES & set(iam.DEFAULT_AI_ROLE_NAMES)


def test_the_tr_settings_role_is_an_ai_role_and_the_manager_composite_is_not() -> None:
    assert not settings_store.admin_like_role("manage-ai-triage-and-remediation")
    # It carries update-tenant-params as well: taking it is taking tenant settings.
    assert settings_store.admin_like_role("ai-triage-and-remediation-manager")
    assert settings_store.admin_like_role("fusion-manager")
    assert all(iam.ROLE_DESCRIPTIONS.get(name) for name in AI_TR_ROLES)


def test_the_settings_api_serves_the_groups(admin_client: TestClient) -> None:
    body = admin_client.get("/api/settings").json()
    groups = body["ai_role_groups"]
    assert [group["key"] for group in groups] == list(GROUPS)
    assert [name for group in groups for name in group["roles"]] == body["default_ai_roles"]
    assert all(group["label"] and group["description"] for group in groups)


def test_a_tenant_without_the_new_roles_can_still_save_the_default(
    admin_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Before Checkmarx One 3.73 the AI T&R roles are not on the tenant: the
    default list (or a capability of it) still saves; a made-up name does not."""
    from app.services import role_sources

    listing = role_sources.ClientRoleListing(
        available=True,
        roles=tuple(
            iam.RoleRef(id=f"id-{name}", name=name) for name in iam.FUSION_LLM_AI_ROLE_NAMES
        ),
    )
    monkeypatch.setattr(role_sources, "tenant_client_roles", lambda *_a, **_k: listing)
    saved = admin_client.put("/api/settings", json={"ai_roles": list(iam.DEFAULT_AI_ROLE_NAMES)})
    assert saved.status_code == 200, saved.text
    assert saved.json()["ai_roles"] == list(iam.DEFAULT_AI_ROLE_NAMES)
    only_triage = admin_client.put("/api/settings", json={"ai_roles": list(GROUPS["ai_triage"])})
    assert only_triage.status_code == 200, only_triage.text
    refused = admin_client.put("/api/settings", json={"ai_roles": ["no-such-role"]})
    assert refused.status_code == 400
    assert refused.json()["detail"]["code"] == "unknown_ai_roles"


# ---------------------------------------------------------------- restrictions


def test_a_tenant_without_the_new_roles_is_restricted_as_before(db: Session) -> None:
    tenant = populated_tenant()
    for name in AI_TR_ROLES:  # before Checkmarx One 3.73
        tenant.client_roles.pop(name, None)
        for mapped in tenant.role_mappings.values():
            if name in mapped:
                mapped.remove(name)
    limit, before = restrict_alice(db, tenant)
    action = alice_action(db)
    assert action.status == EnforcementStatus.APPLIED
    removed = {role["name"] for role in action.undo_snapshot["removed_roles"]}
    assert removed == set(iam.FUSION_LLM_AI_ROLE_NAMES)
    assert action.undo_snapshot["ai_roles"] == list(iam.DEFAULT_AI_ROLE_NAMES)
    assert action.undo_snapshot["kept_effective"] == []
    raise_budget(db, tenant.client(), limit)
    assert sorted(tenant.role_mappings["user-alice"]) == before


def test_triage_with_ai_goes_with_the_permission_it_carries(db: Session) -> None:
    tenant = populated_tenant()
    tenant.add_client_role("triage-with-ai", contains=["create-ai-triage"])
    alice = tenant.role_mappings["user-alice"]
    alice.remove("create-ai-triage")  # held only through triage-with-ai
    limit, before = restrict_alice(db, tenant)
    action = alice_action(db)
    assert action.status == EnforcementStatus.APPLIED
    assert "triage-with-ai" not in tenant.role_mappings["user-alice"]
    kept = role_sources.kept_from_entries(action.undo_snapshot["kept_effective"])
    assert "create-ai-triage" not in kept
    assert not set(iam.DEFAULT_AI_ROLE_NAMES) & set(tenant.role_mappings["user-alice"])
    raise_budget(db, tenant.client(), limit)
    assert sorted(tenant.role_mappings["user-alice"]) == before


def test_a_list_chosen_by_capability_removes_only_that_capability(db: Session) -> None:
    settings_store.set_value(db, settings_store.KEY_AI_ROLES, list(GROUPS["ai_triage"]))
    db.commit()
    tenant = populated_tenant()
    limit, before = restrict_alice(db, tenant)
    left = set(tenant.role_mappings["user-alice"])
    assert left == set(before) - set(GROUPS["ai_triage"])
    # Fusion and AI Remediation stay.
    assert set(GROUPS["fusion"]) | set(GROUPS["ai_remediation"]) <= left
    raise_budget(db, tenant.client(), limit)
    assert sorted(tenant.role_mappings["user-alice"]) == before


# ------------------------------------------------------------------- migration


@pytest.mark.parametrize(
    ("stored", "after"),
    [
        (list(iam.FUSION_LLM_AI_ROLE_NAMES), list(iam.DEFAULT_AI_ROLE_NAMES)),  # the default
        (None, None),  # never stored: the code's default applies
        (["create-fusion-scan"], None),  # a choice: kept
        (list(reversed(iam.FUSION_LLM_AI_ROLE_NAMES)), None),  # not exactly the default
        ([*iam.FUSION_LLM_AI_ROLE_NAMES, "create-ai-triage"], None),
    ],
)
def test_the_migration_moves_only_the_previous_default(
    tmp_path: Path, stored: list[str] | None, after: list[str] | None
) -> None:
    url = _migration_url(tmp_path)
    config = alembic_config(url)
    command.upgrade(config, "d3a7f1c9e5b2")
    engine = create_engine(url)
    _stored(engine, stored)
    command.upgrade(config, "f4b8c2e6a1d9")
    assert _read(engine) == (after if after is not None else stored)
    command.downgrade(config, "d3a7f1c9e5b2")
    assert _read(engine) == stored
    engine.dispose()
