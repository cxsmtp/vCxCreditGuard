"""An in-memory Checkmarx One tenant for tests.

Serves every endpoint the utility calls, over ``httpx.MockTransport``, and holds
mutable state so a test can assert on what enforcement actually changed rather
than only on which calls were made. Response shapes mirror the real payloads,
including their inconsistencies: some consumption rows carry an email in ``name``
and no ``email`` field at all.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

import httpx

from app.checkmarx.client import CheckmarxClient
from app.checkmarx.token import TokenManager
from app.checkmarx.usage import FALLBACK_PROBE_VIEW
from app.core.config import get_settings
from tests.conftest import make_api_key

TENANT = "acme-corp"
IAM_BASE = "https://eu.iam.checkmarx.net"
API_BASE = "https://eu.ast.checkmarx.net/api"
CLIENT_UUID = "5770afc3-605f-4a5d-a041-02a139096cd0"

ALL_ROLES: dict[str, str] = {
    "view-risk-management": "62660f23-52cb-4361-9d49-7abae5e520f8",
    "view-risk-management-dashboard": "72660f23-52cb-4361-9d49-7abae5e520f9",
    "view-risk-management-tab": "82660f23-52cb-4361-9d49-7abae5e520fa",
    "view-projects": "92660f23-52cb-4361-9d49-7abae5e520fb",
    "view-scans": "a2660f23-52cb-4361-9d49-7abae5e520fc",
    # The default AI roles (iam.DEFAULT_AI_ROLE_NAMES).
    "create-fusion-scan": "b2660f23-52cb-4361-9d49-7abae5e520fd",
    "manage-fusion": "c2660f23-52cb-4361-9d49-7abae5e520fe",
    "update-llm-scan-mode": "d2660f23-52cb-4361-9d49-7abae5e520ff",
    "manage-llm-configuration": "e2660f23-52cb-4361-9d49-7abae5e52100",
    # AI Triage & Remediation (CX-3066), as on a tenant from Checkmarx One 3.73.
    "create-ai-triage": "f2660f23-52cb-4361-9d49-7abae5e52101",
    "triage-with-ai": "f2660f23-52cb-4361-9d49-7abae5e52102",
    "create-ai-remediation": "f2660f23-52cb-4361-9d49-7abae5e52103",
    "remediate-with-ai": "f2660f23-52cb-4361-9d49-7abae5e52104",
    "manage-ai-triage-and-remediation": "f2660f23-52cb-4361-9d49-7abae5e52105",
}


@dataclass
class FakeTenant:
    users: list[dict[str, Any]] = field(default_factory=list)
    groups: list[dict[str, Any]] = field(default_factory=list)
    projects: list[dict[str, Any]] = field(default_factory=list)
    applications: list[dict[str, Any]] = field(default_factory=list)
    # viewBy -> list of item dicts, exactly as the API would return them.
    consumption: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    # The tenant AI credit pool returned by GET /api/credits/info. None models a
    # tenant/endpoint that does not report it (the call 404s or errors).
    credit_info: dict[str, Any] | None = field(
        default_factory=lambda: {
            "totalCredits": 1000,
            "usedCredits": 150,
            "availableCredits": 850,
        }
    )
    # user id -> role names currently mapped
    role_mappings: dict[str, list[str]] = field(default_factory=dict)
    # The client's roles (name -> id), served by GET clients/{uuid}/roles.
    client_roles: dict[str, str] = field(default_factory=lambda: dict(ALL_ROLES))
    # Composite client roles: role name -> the role names it contains.
    composite_roles: dict[str, list[str]] = field(default_factory=dict)
    # Role descriptions, as Keycloak's full role representation carries them.
    role_descriptions: dict[str, str] = field(default_factory=dict)
    # user id -> ids of the groups the user is a direct member of, as the
    # Keycloak admin GET users/{id}/groups reports them (with their paths).
    user_groups: dict[str, list[str]] = field(default_factory=dict)
    # group id -> client role names mapped to the group.
    group_role_mappings: dict[str, list[str]] = field(default_factory=dict)
    # Answer 2xx to an Auto Triage PUT but keep nothing, like a project that
    # cannot override an account-wide ("select all") Auto Triage setting.
    ignore_auto_triage_writes: bool = False
    # project id -> the auto_triage entry's allowOverride, verbatim.
    auto_triage_allow_override: dict[str, Any] = field(default_factory=dict)
    # Answer 2xx to a remediationSeverities PATCH but keep nothing.
    drop_pr_remediation_writes: bool = False
    # project id -> {"enabled": bool, "config": {...}}
    auto_triage: dict[str, dict[str, Any]] = field(default_factory=dict)
    # repo id -> remediation severities
    repo_severities: dict[str, list[str]] = field(default_factory=dict)
    # How the repos-manager read carries remediationSeverities, and the only
    # shape a PATCH is accepted in (anything else answers 400): "wrapped"
    # ({"value": [...], "isEditable": true}, as on a live tenant), "list" (the
    # older bare list), or "string" (a shape CreditGuard does not know).
    repo_severities_shape: str = "wrapped"
    # The wrapped form's isEditable, as served.
    repo_severities_editable: bool = True
    # Every repos-manager PATCH body, as (repo id, body), for assertions.
    repo_patches: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    # project id -> the auto_remediation feature entry, as a live tenant lists
    # it next to auto_triage. A PUT that leaves it out resets it (to off, with
    # no config), the way a tenant that takes the PUT as the whole
    # configuration would.
    auto_remediation: dict[str, dict[str, Any]] = field(default_factory=dict)
    # project id -> the top level allowAiUsage of the AI agent configuration
    # (inherited from the tenant; True when absent).
    allow_ai_usage: dict[str, bool] = field(default_factory=dict)
    # Every Auto Triage PUT body, as (project id, body), for assertions.
    auto_triage_puts: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    # project id -> scans, in the shape GET /api/scans/ returns them.
    scans: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    # Every GET /api/scans/ query, as parsed parameters, for assertions.
    scan_queries: list[dict[str, list[str]]] = field(default_factory=list)
    # project id -> entries of GET /api/configuration/project?project-id=...
    project_config: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    # Every PATCH /api/configuration/project body, as (project id, entries).
    config_patches: list[tuple[str, list[dict[str, Any]]]] = field(default_factory=list)
    # Answer a PATCH that locks an entry (allowOverride false) with 400, like a
    # tenant that does not accept the lock.
    reject_config_lock: bool = False
    # Answer 2xx to a lock (allowOverride false) but keep allowOverride as it
    # was, like a tenant that does not support the lock.
    drop_config_lock: bool = False
    # Answer 2xx to a project configuration PATCH but keep nothing.
    drop_config_writes: bool = False
    # Answer 2xx to a fusionScanConfig PATCH but keep nothing.
    drop_repo_fusion_writes: bool = False
    # repo id -> fusionScanConfig. A repo absent here has no fusionScanConfig
    # in its settings (the read does not include it).
    repo_fusion: dict[str, dict[str, Any]] = field(default_factory=dict)
    # GET /api/v1/credits/action-rates. None: the endpoint answers 404.
    action_rates: list[dict[str, Any]] | None = field(
        default_factory=lambda: [
            {
                "action_type": "fusion_scan_-_haiku_4.5",
                "credits_per_action": "1.5",
                "display_name": "Fusion Scan - Haiku 4.5",
                "is_active": True,
            },
            {
                "action_type": "fusion_scan_-_opus_4.7",
                "credits_per_action": "2.5",
                "display_name": "Fusion Scan - Opus 4.7",
                "is_active": True,
            },
            {
                "action_type": "fusion_scan_-_opus_5.5",
                "credits_per_action": "2",
                "display_name": "Fusion Scan - Opus 5.5",
                "is_active": True,
            },
        ]
    )

    # GET /api/credits/activity rows, as the API returns them (dates as ISO
    # strings). None: the endpoint answers 404, as on a tenant without it.
    activity: list[dict[str, Any]] | None = None
    # Answer the activity log with this status instead.
    activity_status: int | None = None
    # Called with the page number before each activity page is served: lets a
    # test change the log between two page requests (drift).
    activity_hook: Callable[[int], None] | None = None
    # Serve at most this many rows per activity page, whatever size is asked.
    activity_page_cap: int | None = None
    # Reorders rows of the same date differently on every request.
    activity_tie_shuffle: Any = None
    # Serves the activity log newest first, ignoring sort_order.
    activity_ignore_sort: bool = False
    activity_requests: list[dict[str, list[str]]] = field(default_factory=list)

    # Test controls
    unsupported_views: set[str] = field(default_factory=set)
    # Mirrors the real endpoint: an unrecognised viewBy answers 200 with this
    # dimension's rows instead of failing. Set to "user" to reproduce that.
    fallback_view: str | None = None
    probe_fails: bool = False
    probe_calls: int = 0
    fail_paths: dict[str, int] = field(default_factory=dict)
    # (METHOD, path fragment) -> status code: fail one kind of request only, for
    # example writes to role mappings while reads still work.
    fail_requests: dict[tuple[str, str], int] = field(default_factory=dict)
    # viewBy -> status code: fail consumption for one dimension only.
    fail_views: dict[str, int] = field(default_factory=dict)
    # Serve an empty page from this page number on, while still advertising the
    # full page count: a truncated answer.
    empty_from_page: int | None = None
    page_size_override: int | None = None
    users_requires_paging: bool = False
    requests: list[tuple[str, str]] = field(default_factory=list)
    # What the token endpoint hands out. Opaque by default; access_token_with()
    # builds a JWT-shaped one carrying role claims.
    access_token: str = "fake-access-token"
    # Called with every request before it is answered. Lets a test observe the
    # state of the world at the exact moment the utility is talking to Checkmarx.
    on_request: Callable[[httpx.Request], None] | None = None

    # ------------------------------------------------------------- convenience

    def add_user(
        self,
        *,
        user_id: str,
        username: str,
        email: str | None = None,
        first_name: str | None = None,
        last_name: str | None = None,
        groups: list[str] | None = None,
        roles: list[str] | None = None,
        enabled: bool = True,
    ) -> None:
        role_names = roles if roles is not None else list(ALL_ROLES)
        self.users.append(
            {
                "id": user_id,
                "username": username,
                "email": email,
                "firstName": first_name,
                "lastName": last_name,
                "isEnabled": enabled,
                "authProvider": "saml",
                "roles": role_names,
                "groups": groups or [],
            }
        )
        self.role_mappings[user_id] = list(role_names)

    def add_group(
        self,
        *,
        group_id: str,
        name: str,
        path: str | None = None,
        roles: list[str] | None = None,
    ) -> None:
        self.groups.append(
            {
                "id": group_id,
                "name": name,
                "path": path or f"/{name}",
                "subGroupCount": 0,
                "subGroups": [],
            }
        )
        if roles is not None:
            self.group_role_mappings[group_id] = list(roles)

    def add_client_role(
        self,
        name: str,
        *,
        contains: list[str] | None = None,
        description: str | None = None,
    ) -> None:
        """A client role on ast-app; ``contains`` makes it a composite role."""
        self.client_roles.setdefault(name, f"role-{name}")
        if contains is not None:
            self.composite_roles[name] = list(contains)
        if description is not None:
            self.role_descriptions[name] = description

    def join_group(self, user_id: str, group_id: str) -> None:
        self.user_groups.setdefault(user_id, []).append(group_id)

    def _known_role(self, name: str) -> bool:
        # ALL_ROLES as well: a test may add a role to the module-level table.
        return name in self.client_roles or name in ALL_ROLES

    def _role_payload(self, name: str) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "id": self.client_roles.get(name) or ALL_ROLES[name],
            "name": name,
            "composite": name in self.composite_roles,
            "clientRole": True,
            "containerId": CLIENT_UUID,
        }
        if name in self.role_descriptions:
            payload["description"] = self.role_descriptions[name]
        return payload

    def _group_by_id(self, group_id: str) -> dict[str, Any] | None:
        return next((group for group in self.groups if group["id"] == group_id), None)

    def _expanded(self, names: list[str]) -> set[str]:
        """The roles named, with everything their composites contain."""
        found: set[str] = set()
        pending = list(names)
        while pending:
            name = pending.pop()
            if name in found:
                continue
            found.add(name)
            pending.extend(self.composite_roles.get(name, []))
        return found

    def effective_roles(self, user_id: str) -> set[str]:
        """Direct, group (parent groups included) and composite roles of a user."""
        names = list(self.role_mappings.get(user_id, []))
        for group_id in self.user_groups.get(user_id, []):
            group = self._group_by_id(group_id)
            paths = [group_id]
            if group is not None:
                parts = group["path"].strip("/").split("/")
                for depth in range(1, len(parts)):
                    parent = "/" + "/".join(parts[:depth])
                    paths.extend(g["id"] for g in self.groups if g["path"] == parent)
            for gid in paths:
                names.extend(self.group_role_mappings.get(gid, []))
        return self._expanded(names)

    def add_project(
        self,
        *,
        project_id: str,
        name: str,
        group_ids: list[str] | None = None,
        repo_id: str | int | None = None,
        auto_triage_enabled: bool = True,
    ) -> None:
        payload: dict[str, Any] = {"id": project_id, "name": name, "groups": group_ids or []}
        if repo_id:
            # Keep the payload value as given so tests can reproduce the real
            # API reporting repoId as an integer, but key the severities store
            # by the string form the repos-manager URL will contain.
            payload["repoId"] = repo_id
            self.repo_severities[str(repo_id)] = ["CRITICAL", "HIGH"]
        self.projects.append(payload)
        self.auto_triage[project_id] = {
            "enabled": auto_triage_enabled,
            "config": {
                "branches": ["main"],
                "scannerTypes": ["SAST", "SCA"],
                "riskStatuses": ["NEW"],
                "severityLevels": ["CRITICAL", "HIGH"],
            },
        }
        self.auto_remediation[project_id] = _default_auto_remediation()
        self.set_fusion_setting(project_id, value="true", origin="Project", allow_override=True)

    def set_fusion_setting(
        self,
        project_id: str,
        *,
        value: str | None,
        origin: str = "Project",
        allow_override: bool = True,
        is_persisted: bool = True,
    ) -> None:
        """The project's scan settings, as GET /api/configuration/project lists them.

        ``value`` None leaves the Fusion entry out altogether. ``is_persisted``
        False is an entry the project has no value of its own for: a live
        tenant still reports it with ``originLevel`` ``Project`` (and an empty
        value).
        """
        entries: list[dict[str, Any]] = [
            {
                "key": "scan.config.ai.llmModel",
                "name": "LLM Model",
                "category": "ai",
                "originLevel": "Tenant",
                "value": "opus-5.5",
                "valuetype": "String",
                "allowOverride": True,
                "isPersisted": True,
            },
            {
                "key": "scan.config.ai.allowAiUsage",
                "name": "Allow AI Usage",
                "category": "ai",
                "originLevel": "Tenant",
                "value": "true",
                "valuetype": "Bool",
                "allowOverride": True,
                "isPersisted": True,
            },
        ]
        if value is not None:
            entries.append(
                {
                    "key": "scan.config.ai.fusionEnabled",
                    "name": "Fusion Scan",
                    "category": "ai",
                    "originLevel": origin,
                    "value": value,
                    "valuetype": "Bool",
                    "allowOverride": allow_override,
                    "isPersisted": is_persisted,
                }
            )
        self.project_config[project_id] = entries

    def fusion_setting(self, project_id: str) -> dict[str, Any] | None:
        return next(
            (
                entry
                for entry in self.project_config.get(project_id, [])
                if entry["key"] == "scan.config.ai.fusionEnabled"
            ),
            None,
        )

    def add_application(
        self, *, application_id: str, name: str, project_ids: list[str] | None = None
    ) -> None:
        self.applications.append(
            {"id": application_id, "name": name, "projectIds": project_ids or []}
        )

    def set_user_credits(
        self,
        *,
        name: str,
        credits: int | float,
        email: str | None = None,
        actions: dict[str, int] | None = None,
    ) -> None:
        """Add or replace a viewBy=user consumption row."""
        item: dict[str, Any] = {
            "name": name,
            # A string, as a live tenant sends it.
            "creditsUsed": str(credits),
            "percentOfTotal": 0.1,
            "actionsPerformed": {
                "actions": [
                    {"actionType": action, "transactionCount": count}
                    for action, count in (actions or {"triage": 1}).items()
                ],
                "total": sum((actions or {"triage": 1}).values()),
            },
        }
        if email:
            item["email"] = email
            item["userEmail"] = email
        rows = self.consumption.setdefault("user", [])
        for index, existing in enumerate(rows):
            if existing.get("name") == name:
                rows[index] = item
                return
        rows.append(item)

    def set_entity_credits(
        self,
        *,
        view: str,
        name: str,
        credits: int | float,
        entity_id: str | None = None,
        actions: dict[str, int] | None = None,
    ) -> None:
        """Add or replace a row of a non-user dimension.

        ``actions`` adds the per action transaction breakdown the real project
        rows carry, for example ``{"auto_triage": 4, "triage": 1}``.
        """
        # creditsUsed as a string, as a live tenant sends it.
        item: dict[str, Any] = {"name": name, "creditsUsed": str(credits), "percentOfTotal": 1.0}
        if entity_id:
            # A live tenant's rows carry no id (they match by name). An id is
            # kept here for the parser's id branch, which is for payloads that
            # may carry one in future.
            item["id"] = entity_id
        if actions:
            item["actionsPerformed"] = {
                "actions": [
                    {"actionType": action, "transactionCount": count}
                    for action, count in actions.items()
                ],
                "total": sum(actions.values()),
            }
        rows = self.consumption.setdefault(view, [])
        for index, existing in enumerate(rows):
            if existing.get("name") == name or (entity_id and existing.get("id") == entity_id):
                rows[index] = item
                return
        rows.append(item)

    def set_auto_triage_config(
        self, project_id: str, *, enabled: bool, branches: list[str] | None
    ) -> None:
        """The project's auto triage configuration, as the coordinator reports it."""
        config: dict[str, Any] = {
            "scannerTypes": ["SAST", "SCA"],
            "riskStatuses": ["NEW", "RECURRENT"],
            "severityLevels": ["CRITICAL", "HIGH"],
        }
        if branches is not None:
            config["branches"] = branches
        self.auto_triage[project_id] = {"enabled": enabled, "config": config}

    def add_scan(
        self,
        *,
        project_id: str,
        scan_id: str,
        initiator: str | None,
        completed_at: datetime,
        branch: str = "main",
        status: str = "Completed",
        created_at: datetime | None = None,
        source_origin: str = "webapp",
        engines: list[str] | None = None,
        ai: dict[str, Any] | None = None,
        metadata_in_listing: bool = True,
    ) -> None:
        """A scan in the shape of GET /api/scans/ (synthetic data only).

        ``ai`` is the scan's ``metadata.configs[type=ai].value`` (for example
        ``{"fusionEnabled": "true", "llmModel": "opus-5.5"}``). With
        ``metadata_in_listing`` False only the scan's own read carries it.
        """
        created = created_at or completed_at - timedelta(minutes=10)
        payload: dict[str, Any] = {
            "id": scan_id,
            "status": status,
            "statusDetails": [{"name": "general", "status": status, "details": ""}],
            "branch": branch,
            "createdAt": _iso(created),
            "updatedAt": _iso(completed_at),
            "projectId": project_id,
            "projectName": project_id,
            "userAgent": "test-agent",
            "initiator": initiator,
            "tags": {},
            "engines": engines or ["sast", "sca"],
            "sourceType": "github",
            "sourceOrigin": source_origin,
        }
        configs: list[dict[str, Any]] = [{"type": "sast", "value": {"incremental": "false"}}]
        if ai is not None:
            configs.append({"type": "ai", "value": dict(ai)})
        payload["metadata"] = {"id": scan_id, "type": "upload", "configs": configs}
        if not metadata_in_listing:
            payload["_metadata_only_in_detail"] = True
        self.scans.setdefault(project_id, []).append(payload)

    # ----------------------------------------------------------------- routing

    def handler(self, request: httpx.Request) -> httpx.Response:
        url = urlparse(str(request.url))
        path = url.path
        params = parse_qs(url.query)
        self.requests.append((request.method, path))
        if self.on_request is not None:
            self.on_request(request)

        for fragment, status_code in self.fail_paths.items():
            if fragment in path:
                return httpx.Response(status_code, json={"message": "forced failure"})
        for (method, fragment), status_code in self.fail_requests.items():
            if request.method == method and fragment in path:
                return httpx.Response(status_code, json={"message": "forced failure"})

        if path.endswith("/protocol/openid-connect/token"):
            return httpx.Response(200, json={"access_token": self.access_token, "expires_in": 1800})

        if path.endswith(f"/auth/realms/{TENANT}/users/v2"):
            return self._users_response(params)

        if path.endswith(f"/auth/realms/{TENANT}/groups"):
            return httpx.Response(
                200,
                json={
                    "count": len(self.groups),
                    "filteredCount": len(self.groups),
                    "groups": self.groups,
                },
            )

        if path.endswith("/api/projects"):
            return self._paged(self.projects, "projects", params)

        if path.endswith("/api/applications"):
            return self._paged(self.applications, "applications", params)

        if path.endswith("/api/credits/consumption"):
            return self._consumption_response(params)

        if path.endswith("/api/credits/activity"):
            return self._activity_response(params)

        if path.endswith("/api/credits/info"):
            if self.credit_info is None:
                return httpx.Response(404, json={"message": "no credit info for this tenant"})
            return httpx.Response(200, json=self.credit_info)

        if path.endswith(f"/auth/admin/realms/{TENANT}/clients"):
            return httpx.Response(200, json=[{"id": CLIENT_UUID, "clientId": "ast-app"}])

        if path.endswith(f"/clients/{CLIENT_UUID}/roles"):
            return httpx.Response(
                200,
                json=[self._role_payload(name) for name in {**ALL_ROLES, **self.client_roles}],
            )

        if f"/clients/{CLIENT_UUID}/roles/" in path and path.endswith("/composites"):
            role_name = unquote(path.split("/roles/")[1].rsplit("/composites", 1)[0])
            if role_name not in self.client_roles:
                return httpx.Response(404, json={"error": "Could not find role"})
            return httpx.Response(
                200,
                json=[
                    self._role_payload(child)
                    for child in self.composite_roles.get(role_name, [])
                    if child in self.client_roles
                ],
            )

        if f"/auth/admin/realms/{TENANT}/groups/" in path and "/role-mappings/clients/" in path:
            group_id = path.split("/groups/")[1].split("/role-mappings")[0]
            names = list(self.group_role_mappings.get(group_id, []))
            if path.endswith("/composite"):
                names = sorted(self._expanded(names))
            return httpx.Response(
                200, json=[self._role_payload(name) for name in names if name in self.client_roles]
            )

        if f"/auth/admin/realms/{TENANT}/users/" in path and path.endswith("/groups"):
            user_id = path.split("/users/")[1].split("/groups")[0]
            return httpx.Response(
                200,
                json=[
                    {"id": group["id"], "name": group["name"], "path": group["path"]}
                    for group_id in self.user_groups.get(user_id, [])
                    if (group := self._group_by_id(group_id)) is not None
                ],
            )

        if "/role-mappings/clients/" in path and path.endswith("/composite"):
            user_id = path.split("/users/")[1].split("/role-mappings")[0]
            return httpx.Response(
                200,
                json=[
                    self._role_payload(name)
                    for name in sorted(self.effective_roles(user_id))
                    if self._known_role(name)
                ],
            )

        if "/role-mappings/clients/" in path:
            return self._role_mapping_response(request, path)

        if "/ai-agents-coordinator/projects/" in path:
            return self._auto_triage_response(request, path)

        if "/repos-manager/repo/" in path:
            return self._repo_response(request, path, params)

        if path.rstrip("/").endswith("/api/scans") and request.method == "GET":
            return self._scans_response(params)

        if "/api/scans/" in path and request.method == "GET":
            scan_id = path.rstrip("/").rsplit("/", 1)[1]
            for rows in self.scans.values():
                for row in rows:
                    if row["id"] == scan_id:
                        return httpx.Response(200, json=_public_scan(row, detail=True))
            return httpx.Response(404, json={"message": "no such scan"})

        if path.rstrip("/").endswith("/api/configuration/project"):
            return self._project_config_response(request, params)

        if path.rstrip("/").endswith("/api/v1/credits/action-rates"):
            if self.action_rates is None:
                return httpx.Response(404, json={"message": "not found"})
            return httpx.Response(
                200, json={"count": len(self.action_rates), "rates": self.action_rates}
            )

        return httpx.Response(404, json={"message": f"no fake route for {path}"})

    # ---------------------------------------------------------------- handlers

    def _users_response(self, params: dict[str, list[str]]) -> httpx.Response:
        if not self.users_requires_paging:
            return httpx.Response(200, json={"filteredCount": len(self.users), "users": self.users})
        # Simulate a Keycloak-style endpoint that caps each page and paginates
        # with `first` (0-based offset) and `max`.
        cap = 2
        first = params.get("first")
        if first is None:
            # Unparameterised call under-reports to force the caller to page.
            window = self.users[:1]
        else:
            offset = int(first[0] or 0)
            size = min(int(params.get("max", [str(cap)])[0]), cap)
            window = self.users[offset : offset + size]
        return httpx.Response(200, json={"filteredCount": len(self.users), "users": window})

    def _paged(
        self, rows: list[dict[str, Any]], key: str, params: dict[str, list[str]]
    ) -> httpx.Response:
        limit = int(params.get("limit", ["100"])[0])
        offset = int(params.get("offset", ["0"])[0])
        window = rows[offset : offset + limit]
        return httpx.Response(200, json={"totalCount": len(rows), key: window})

    def _consumption_response(self, params: dict[str, list[str]]) -> httpx.Response:
        view = params.get("viewBy", ["user"])[0]
        if view in self.fail_views:
            return httpx.Response(self.fail_views[view], json={"message": "forced failure"})
        if view in self.unsupported_views:
            return httpx.Response(
                400, json={"message": f"viewBy {view} is not supported on this tenant"}
            )

        known = view in self.consumption
        if not known:
            if view == FALLBACK_PROBE_VIEW:
                self.probe_calls += 1
                if self.probe_fails:
                    return httpx.Response(500, json={"message": "probe failed"})
            # The real endpoint does not reject an unknown dimension, it quietly
            # serves the user view.
            rows = self.consumption.get(self.fallback_view, []) if self.fallback_view else []
        else:
            rows = self.consumption.get(view, [])
        size = self.page_size_override or int(params.get("size", ["100"])[0])
        page = int(params.get("page", ["1"])[0])
        start = (page - 1) * size
        window = rows[start : start + size]
        if self.empty_from_page is not None and page >= self.empty_from_page:
            window = []
        total_pages = max(1, -(-len(rows) // size)) if rows else 1
        return httpx.Response(
            200,
            json={
                "items": window,
                "totalItems": len(rows),
                "totalPages": total_pages,
                "currentPage": page,
            },
        )

    def add_activity(
        self,
        *,
        date: str,
        credits: str | int | float,
        project_id: str | None,
        user: str = "",
        email: str = "",
        application_id: str | None = None,
        action: str = "Triage",
        scan_id: str | None = None,
        scanner: str = "sast",
    ) -> dict[str, Any]:
        """Append one row of the credit activity log (never merged with an
        identical one: identical rows are distinct events)."""
        row: dict[str, Any] = {
            "date": date,
            "action": action,
            "creditsUsed": str(credits),
            "user": user,
            "userEmail": email,
            "projects": [f"name-of-{project_id}"] if project_id else [],
            "projectIds": [project_id] if project_id else [],
            "applications": [f"name-of-{application_id}"] if application_id else [],
            "applicationIds": [application_id] if application_id else [],
            "scanner": scanner,
            "risks": [],
            "environments": [],
            "environmentIds": [],
            "scans": [scan_id] if scan_id else [],
            "scanIds": [scan_id] if scan_id else [],
        }
        if self.activity is None:
            self.activity = []
        self.activity.append(row)
        return row

    def _activity_response(self, params: dict[str, list[str]]) -> httpx.Response:
        self.activity_requests.append(params)
        if self.activity_status is not None:
            return httpx.Response(self.activity_status, json={"message": "forced failure"})
        if self.activity is None:
            return httpx.Response(404, json={"message": "no fake route for activity"})
        page = int(params.get("page", ["1"])[0])
        if self.activity_hook is not None:
            self.activity_hook(page)
        size = int(params.get("size", ["100"])[0])
        if self.activity_page_cap:
            size = min(size, self.activity_page_cap)
        # A stable sort by date: rows of one date keep the order they were
        # added in, unless a shuffle reorders them for this request.
        rows = list(self.activity)
        if self.activity_tie_shuffle is not None:
            self.activity_tie_shuffle.shuffle(rows)
        rows.sort(key=lambda row: _parse(row["date"]))
        descending = params.get("sort_order", ["desc"])[0] != "asc" or self.activity_ignore_sort
        if descending:
            rows.reverse()
        start = (page - 1) * size
        window = rows[start : start + size]
        total_pages = -(-len(rows) // size) if rows else 0
        return httpx.Response(
            200,
            json={
                "items": window,
                "totalItems": len(rows),
                "totalPages": total_pages,
                "currentPage": page,
            },
        )

    def _scans_response(self, params: dict[str, list[str]]) -> httpx.Response:
        """GET /api/scans/: newest first, filtered by project, branch and from-date."""
        self.scan_queries.append(params)
        project_id = params.get("project-id", [""])[0]
        rows = list(self.scans.get(project_id, []))
        total = len(rows)
        branch = params.get("branch", [None])[0]
        if branch:
            rows = [row for row in rows if row["branch"] == branch]
        since = params.get("from-date", [None])[0]
        if since:
            floor = _parse(since)
            rows = [row for row in rows if _parse(row["createdAt"]) >= floor]
        rows.sort(key=lambda row: row["createdAt"], reverse=True)
        limit = int(params.get("limit", ["20"])[0])
        offset = int(params.get("offset", ["0"])[0])
        return httpx.Response(
            200,
            json={
                "totalCount": total,
                "filteredTotalCount": len(rows),
                "scans": [_public_scan(row) for row in rows[offset : offset + limit]],
            },
        )

    def _project_config_response(
        self, request: httpx.Request, params: dict[str, list[str]]
    ) -> httpx.Response:
        project_id = params.get("project-id", [""])[0]
        if not project_id:
            return httpx.Response(400, json={"message": "project-id is required"})
        if request.method == "GET":
            return httpx.Response(200, json=self.project_config.get(project_id, []))
        if request.method != "PATCH":
            return httpx.Response(405, json={"message": "only GET and PATCH"})
        body = json.loads(request.content or b"[]")
        if not isinstance(body, list):
            return httpx.Response(400, json={"message": "expected a list"})
        if self.reject_config_lock and any(
            isinstance(entry, dict) and entry.get("allowOverride") is False for entry in body
        ):
            return httpx.Response(400, json={"message": "allowOverride cannot be changed"})
        self.config_patches.append((project_id, body))
        if self.drop_config_writes:
            return httpx.Response(204)
        entries = self.project_config.setdefault(project_id, [])
        for update in body:
            for index, entry in enumerate(entries):
                if entry["key"] == update.get("key"):
                    kept = dict(update)
                    if self.drop_config_lock and kept.get("allowOverride") is False:
                        kept["allowOverride"] = entry.get("allowOverride")
                    # Written at the project level: it now has a value of its own.
                    kept["isPersisted"] = True
                    entries[index] = {**entry, **kept}
                    break
            else:
                entries.append(dict(update))
        return httpx.Response(204)

    def _role_mapping_response(self, request: httpx.Request, path: str) -> httpx.Response:
        user_id = path.split("/users/")[1].split("/role-mappings")[0]
        current = self.role_mappings.setdefault(user_id, [])

        if request.method == "GET":
            return httpx.Response(
                200,
                json=[self._role_payload(name) for name in current if self._known_role(name)],
            )

        body = json.loads(request.content or b"[]")
        names = [entry["name"] for entry in body if isinstance(entry, dict)]
        if request.method == "DELETE":
            self.role_mappings[user_id] = [name for name in current if name not in names]
        elif request.method == "POST":
            self.role_mappings[user_id] = current + [name for name in names if name not in current]
        return httpx.Response(204)

    def _auto_triage_response(self, request: httpx.Request, path: str) -> httpx.Response:
        """The project's AI agent configuration, in the shape a live tenant
        returns it: ``auto_triage`` and ``auto_remediation``, each with its
        ``allowOverride``, and a top level ``allowAiUsage``. A PUT is taken as
        the whole configuration: a feature it leaves out is reset."""
        project_id = path.split("/projects/")[1].split("/configuration")[0]
        state = self.auto_triage.setdefault(
            project_id, {"enabled": False, "config": {"branches": ["main"]}}
        )
        remediation = self.auto_remediation.setdefault(project_id, _default_auto_remediation())
        if request.method == "GET":
            configurations: list[dict[str, Any]] = [
                {
                    "feature": "auto_triage",
                    "enabled": state["enabled"],
                    "config": state["config"],
                    "allowOverride": self.auto_triage_allow_override.get(
                        project_id,
                        {
                            "projects": True,
                            "branches": True,
                            "scannerTypes": True,
                            "riskStatuses": True,
                            "severityLevels": True,
                        },
                    ),
                }
            ]
            if remediation:
                configurations.append(json.loads(json.dumps(remediation)))
            return httpx.Response(
                200,
                json={
                    "scope": "project",
                    "projectId": project_id,
                    "allowAiUsage": self.allow_ai_usage.get(project_id, True),
                    "configurations": configurations,
                },
            )
        body = json.loads(request.content or b"{}")
        if self.ignore_auto_triage_writes:
            return httpx.Response(200, json={"status": "ok"})
        self.auto_triage_puts.append((project_id, body))
        seen_remediation = False
        for entry in body.get("configurations", []):
            if entry.get("feature") == "auto_triage":
                state["enabled"] = bool(entry.get("enabled"))
                if entry.get("config"):
                    state["config"] = entry["config"]
                if "allowOverride" in entry:
                    self.auto_triage_allow_override[project_id] = entry["allowOverride"]
            elif entry.get("feature") == "auto_remediation":
                seen_remediation = True
                self.auto_remediation[project_id] = json.loads(json.dumps(entry))
        if not seen_remediation and remediation:
            # Left out of the PUT: reset, as the whole configuration was replaced.
            self.auto_remediation[project_id] = {
                "feature": "auto_remediation",
                "enabled": False,
                "config": {},
            }
        return httpx.Response(200, json={"status": "ok"})

    def _repo_response(
        self, request: httpx.Request, path: str, params: dict[str, list[str]]
    ) -> httpx.Response:
        repo_id = path.split("/repos-manager/repo/")[1]
        if request.method == "GET":
            if "projectId" not in params:
                return httpx.Response(400, json={"message": "projectId is required"})
            severities = list(self.repo_severities.get(repo_id, []))
            served: Any = severities
            if self.repo_severities_shape == "wrapped":
                served = {"value": severities, "isEditable": self.repo_severities_editable}
            elif self.repo_severities_shape == "null":
                served = {"value": None, "isEditable": True}
            elif self.repo_severities_shape == "string":
                served = ",".join(severities)
            settings: dict[str, Any] = {
                "id": repo_id,
                "prDecorationEnabled": {"value": True, "isEditable": True},
                "remediationSeverities": served,
            }
            if repo_id in self.repo_fusion:
                settings["fusionScanConfig"] = dict(self.repo_fusion[repo_id])
            return httpx.Response(200, json=settings)
        if request.method != "PATCH":
            return httpx.Response(405, json={"message": "only PATCH is implemented"})
        if "projectId" not in params:
            return httpx.Response(400, json={"message": "projectId is required"})
        body = json.loads(request.content or b"{}")
        self.repo_patches.append((repo_id, body))
        if "remediationSeverities" in body:
            sent = body["remediationSeverities"]
            if self.repo_severities_shape == "wrapped":
                ok = isinstance(sent, dict) and isinstance(sent.get("value"), list)
                values = sent.get("value") if ok else None
            else:
                ok = isinstance(sent, list)
                values = sent
            if not ok:
                return httpx.Response(400, json={"message": "remediationSeverities: bad shape"})
            if not self.drop_pr_remediation_writes:
                self.repo_severities[repo_id] = list(values or [])
        if isinstance(body.get("fusionScanConfig"), dict) and not self.drop_repo_fusion_writes:
            self.repo_fusion[repo_id] = dict(body["fusionScanConfig"])
        return httpx.Response(200, json={"status": "ok"})

    # ------------------------------------------------------------------ client

    def client(self) -> CheckmarxClient:
        http = httpx.Client(transport=httpx.MockTransport(self.handler))
        api_key = make_api_key(iam_base_url=IAM_BASE, tenant=TENANT)
        tokens = TokenManager(
            api_key=api_key,
            token_endpoint=f"{IAM_BASE}/auth/realms/{TENANT}/protocol/openid-connect/token",
            client=http,
            settings=get_settings(),
        )
        return CheckmarxClient(
            api_base_url=API_BASE,
            iam_base_url=IAM_BASE,
            tenant_name=TENANT,
            token_manager=tokens,
            client=http,
            settings=get_settings(),
            sleep=lambda _s: None,
        )


def access_token_with(
    *,
    realm_roles: list[str] | None = None,
    client_roles: dict[str, list[str]] | None = None,
    groups: list[str] | None = None,
) -> str:
    """A JWT-shaped access token with role claims (synthetic; never verified)."""
    from tests.conftest import b64url

    payload: dict[str, Any] = {
        "sub": "service-account-creditguard",
        "realm_access": {"roles": realm_roles or []},
        "resource_access": {name: {"roles": roles} for name, roles in (client_roles or {}).items()},
    }
    if groups is not None:
        payload["groups"] = groups
    header = b64url({"alg": "RS256", "typ": "JWT"})
    return f"{header}.{b64url(payload)}.c2lnbmF0dXJl"


def _public_scan(row: dict[str, Any], *, detail: bool = False) -> dict[str, Any]:
    """A stored scan as the API returns it: the listing may leave metadata out."""
    hidden = row.get("_metadata_only_in_detail")
    out = {key: value for key, value in row.items() if not key.startswith("_")}
    if hidden and not detail:
        out.pop("metadata", None)
    return out


def _default_auto_remediation() -> dict[str, Any]:
    """The auto_remediation feature entry, as a live tenant lists it (synthetic)."""
    return {
        "feature": "auto_remediation",
        "enabled": True,
        "config": {
            "branches": ["main"],
            "scannerTypes": ["SAST", "SCA"],
            "riskStates": ["CONFIRMED"],
            "riskStatuses": ["NEW"],
            "severityLevels": ["CRITICAL", "HIGH"],
            "riskAggregation": False,
            "aggregationLimit": 50,
        },
        "allowOverride": {
            "projects": True,
            "branches": True,
            "scannerTypes": True,
            "riskStates": True,
            "riskStatuses": True,
            "severityLevels": True,
            "riskAggregation": True,
            "aggregationLimit": True,
        },
    }


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _parse(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def populated_tenant() -> FakeTenant:
    """A small tenant with the shapes the real one exhibits.

    Deliberately includes an unmatchable consumption row and a user whose only
    identifier is a display name, because both occur in the real feed.
    """
    tenant = FakeTenant()
    tenant.add_group(group_id="grp-platform", name="AA-Platform")
    tenant.add_group(group_id="grp-payments", name="Payments")

    tenant.add_user(
        user_id="user-alice",
        username="alice.archer@example.com",
        email="alice.archer@example.com",
        first_name="Alice",
        last_name="Archer",
        groups=["AA-Platform"],
    )
    tenant.add_user(
        user_id="user-bob",
        username="bob.baker@example.com",
        email="bob.baker@example.com",
        first_name="Bob",
        last_name="Baker",
        groups=["Payments"],
    )
    tenant.add_user(
        user_id="user-carol",
        username="carol",
        email="carol.chen@example.com",
        first_name="Carol",
        last_name="Chen",
        groups=["AA-Platform", "Payments"],
    )

    tenant.add_project(
        project_id="proj-api", name="payments/api", group_ids=["grp-payments"], repo_id="repo-1"
    )
    tenant.add_project(project_id="proj-web", name="payments/web", group_ids=["grp-payments"])
    tenant.add_project(project_id="proj-tools", name="platform/tools", group_ids=["grp-platform"])

    tenant.add_application(
        application_id="app-payments", name="Payments", project_ids=["proj-api", "proj-web"]
    )

    # Resolvable by email, by display name, and not at all.
    tenant.set_user_credits(
        name="Alice Archer",
        email="alice.archer@example.com",
        credits=3,
        actions={"remediation": 1},
    )
    tenant.set_user_credits(name="Bob Baker", credits=5, actions={"triage": 5})
    tenant.set_user_credits(name="departed.person@example.com", credits=7)

    tenant.set_entity_credits(
        view="application", name="Payments", credits=12, entity_id="app-payments"
    )
    tenant.set_entity_credits(view="project", name="payments/api", credits=8, entity_id="proj-api")
    tenant.set_entity_credits(view="project", name="payments/web", credits=4, entity_id="proj-web")
    tenant.set_entity_credits(
        view="project", name="platform/tools", credits=2, entity_id="proj-tools"
    )
    # The action dimension in the shape a live tenant returns it: the action's
    # display name, credits as a string, and the transactions nested under
    # actionsPerformed like every other dimension (no id).
    tenant.consumption["action"] = [
        action_row("Triage", credits="9", action_type="triage", transactions=9),
        action_row("Remediation", credits="6", action_type="remediation", transactions=2),
    ]
    return tenant


def action_row(
    name: str, *, credits: str | int | float, action_type: str, transactions: int
) -> dict[str, Any]:
    """One viewBy=action row, in the shape a live tenant returns it."""
    return {
        "name": name,
        "creditsUsed": credits,
        "percentOfTotal": 1.0,
        "actionsPerformed": {
            "actions": [{"actionType": action_type, "transactionCount": transactions}],
            "total": transactions,
        },
    }
