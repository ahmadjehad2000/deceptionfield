"""Every route of the API that writes leaves an audit entry (S8): docs/threat-model.md promises that a change is in the log
wherever it was made, and a route added without one breaks that promise silently. This walks over all of them, follows
the code each one calls, and fails for one that never reaches audit.record. What the entries say is tested where each
route is."""
import ast
import importlib
import inspect
import textwrap
import types
from importlib.util import resolve_name

from deceptionfield import approvals, audit
from deceptionfield.api import api

# Routes that write nothing worth an entry, each with why.
SILENT = {
    "POST /setup/admin/app": "a secret held in the visitor's own session; creating the administrator is the change",
    "POST /me/mfa/app": "the same for a further app; confirming it is audited",
    "POST /me/mfa/passkey/options": "a challenge held in the session; adding the passkey is audited",
    "POST /me/mfa/step-up/options": "a challenge held in the session; the step-up is audited",
    "PATCH /me/preferences": "a person's own clock, time zone and start page",
    "POST /clients/{slug}/plan/recommend": "answers a recommendation and stores nothing",
    "POST /detections/validate": "stores nothing",
    "POST /detections/test": "stores nothing",
    "POST /operations/deployments/{name}/preview": "stores nothing; applying it is audited",
    "POST /settings/updates/check": "asks the worker to look for a new version now; nothing changes",
}


def _calls(function):
    """The functions of this project that `function` calls by name, or by module and name."""
    tree = ast.parse(textwrap.dedent(inspect.getsource(function)))
    names = dict(function.__globals__)
    for node in ast.walk(tree):  # Many functions import what they need in their body.
        if isinstance(node, ast.ImportFrom):
            module = resolve_name("." * node.level + (node.module or ""), names["__package__"]) if node.level else node.module
            for alias in node.names:
                found = getattr(importlib.import_module(module), alias.name, None)
                names[alias.asname or alias.name] = found or importlib.import_module(f"{module}.{alias.name}")
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        called = node.func
        if isinstance(called, ast.Name):
            found = names.get(called.id)
        elif isinstance(called, ast.Attribute) and isinstance(called.value, ast.Name) \
                and isinstance(names.get(called.value.id), types.ModuleType):
            found = getattr(names[called.value.id], called.attr, None)
        else:
            continue
        found = inspect.unwrap(found) if inspect.isfunction(found) else None
        if found is not None and found.__module__.startswith("deceptionfield"):
            yield found


def leaves_an_entry(view):
    # approvals.need writes only while a second admin is asked for, so it does not count.
    waiting, seen = [inspect.unwrap(view)], {approvals.need}
    while waiting:
        function = waiting.pop()
        if function is audit.record:
            return True
        if function not in seen:
            seen.add(function)
            waiting.extend(_calls(function))
    return False


def writing_routes():
    return {f"{method} {prefix}{path}": operation.view_func for prefix, router in api._routers
            for path, view in router.path_operations.items() for operation in view.operations
            for method in operation.methods if method != "GET"}


def test_every_writing_route_leaves_an_audit_entry():
    routes = writing_routes()
    assert len(routes) > 90 and set(SILENT) <= set(routes)
    missing = sorted(name for name, view in routes.items() if name not in SILENT and not leaves_an_entry(view))
    assert missing == [], "call audit.record there, or say in SILENT why nothing is worth an entry"
    assert [name for name in SILENT if leaves_an_entry(routes[name])] == []  # The list holds no more than it must.
