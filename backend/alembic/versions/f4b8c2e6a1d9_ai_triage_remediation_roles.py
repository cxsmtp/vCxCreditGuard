"""The default AI roles add the AI Triage & Remediation roles

Revision ID: f4b8c2e6a1d9
Revises: d3a7f1c9e5b2
Create Date: 2026-12-17

Checkmarx One gives AI Triage and AI Remediation their own access control
(CX-3066, planned for 3.73): ``create-ai-triage`` and ``create-ai-remediation``
trigger them on demand (each also held by a role carrying nothing else,
``triage-with-ai`` and ``remediate-with-ai``), and
``manage-ai-triage-and-remediation`` turns them on, configures them and enables
Auto Triage / Auto Remediation. The default roles a user restriction removes
grow from the four Fusion and LLM roles to those plus these five.

An install that never stored the setting picks the new default up from the
code. The Settings page's "Back to the default" button saves the default list
itself, so an install can hold the previous default as a stored value while
meaning "the default": ``enforcement.ai_roles`` holding exactly the four Fusion
and LLM roles, in that order, becomes the new default. Any other stored list -
a choice an admin made - is left exactly as it is.

Restrictions already in force are not touched: each keeps, and gives back,
exactly the roles it recorded.

Downgrading moves a row holding exactly the new default back to the previous one.
Data only, no schema change.
"""

from __future__ import annotations

import json

import sqlalchemy as sa

from alembic import op

revision = "f4b8c2e6a1d9"
down_revision = "d3a7f1c9e5b2"
branch_labels = None
depends_on = None

KEY = "enforcement.ai_roles"
OLD_DEFAULT = [
    "create-fusion-scan",
    "manage-fusion",
    "update-llm-scan-mode",
    "manage-llm-configuration",
]
NEW_DEFAULT = [
    *OLD_DEFAULT,
    "create-ai-triage",
    "triage-with-ai",
    "create-ai-remediation",
    "remediate-with-ai",
    "manage-ai-triage-and-remediation",
]

_settings = sa.table(
    "app_setting",
    sa.column("key", sa.String),
    sa.column("value", sa.Text),
    sa.column("is_secret", sa.Boolean),
)


def _move(source: list[str], target: list[str]) -> None:
    bind = op.get_bind()
    row = bind.execute(
        sa.select(_settings.c.value, _settings.c.is_secret).where(_settings.c.key == KEY)
    ).first()
    if row is None or row.value is None or row.is_secret:
        return
    try:
        stored = json.loads(row.value)
    except (TypeError, ValueError):
        return
    if stored != source:
        return
    bind.execute(
        sa.update(_settings).where(_settings.c.key == KEY).values(value=json.dumps(target))
    )


def upgrade() -> None:
    _move(OLD_DEFAULT, NEW_DEFAULT)


def downgrade() -> None:
    _move(NEW_DEFAULT, OLD_DEFAULT)
