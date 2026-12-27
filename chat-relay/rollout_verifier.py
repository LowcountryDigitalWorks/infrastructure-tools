#!/usr/bin/env python3
"""Exact-match native rollout identity & rollback verifier for CrewStew.

Pure Python 3.11+ stdlib, zero external dependencies.

Closes GM Dot's PR #449 native identity qualification gap
(LowcountryDigitalWorks/infrastructure-tools#207 comment 8105435562):
  - Linux systemd --user unit readback (Id, FragmentPath, ActiveState,
    SubState, UnitFileState, WorkingDirectory, User, exact parsed ExecStart
    argv vector, and pinned checkout path).
  - Windows Scheduled Task readback (TaskName, TaskPath, State,
    Principal.UserId, single Action Execute + exact Actions.Arguments argv
    vector, Actions.WorkingDirectory, and Trigger Enabled states).
  - Canonical GROKBOT_WEBHOOK_ENABLED env parsing (rejects duplicates,
    export aliases, whitespace-normalized duplicates, and ambiguous values).
  - Strict JSON --check-config (status == "OK" and enabled is False) and
    untruncated poll_only /health JSON validation.
  - Never logs or echoes unrelated env values / secrets.

Exit codes:
  0  All requested checks passed.
  1  Verification failure (fail closed).
  2  CLI usage / argument error.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import json
from pathlib import Path
import re
import shlex
import sys
from typing import Any


EXPECTED_WEBHOOK_ENV_KEY = "GROKBOT_WEBHOOK_ENABLED"
LINUX_STOPPED_UNIT_FILE_STATES = frozenset({"disabled", "masked", "static"})
VALID_DISPOSITIONS = frozenset({"stopped", "poll_only", "identity_only"})


class VerificationError(ValueError):
    """Raised when strict parsing fails closed."""


@dataclass(frozen=True)
class CheckResult:
    name: str
    ok: bool
    disposition: str | None = None
    errors: tuple[str, ...] = ()
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "name": self.name,
            "ok": self.ok,
            "errors": list(self.errors),
        }
        if self.disposition is not None:
            payload["disposition"] = self.disposition
        if self.details:
            payload["details"] = self.details
        return payload


# ---------------------------------------------------------------------------
# Strict JSON parsing (rejects duplicate keys, NaN/Inf, truncation)
# ---------------------------------------------------------------------------

def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise VerificationError(f"Duplicate JSON key: {key!r}")
        obj[key] = value
    return obj


def _reject_constant(value: str) -> Any:
    raise VerificationError(f"Non-standard JSON constant rejected: {value!r}")


def loads_strict_json(raw: str, *, label: str = "JSON") -> Any:
    """Parse JSON strictly, failing closed on duplicates, NaN/Inf, or truncation."""
    if not isinstance(raw, str):
        raise VerificationError(f"{label} must be text")
    if not raw.strip():
        raise VerificationError(f"{label} is empty")
    try:
        return json.loads(
            raw,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except VerificationError:
        raise
    except json.JSONDecodeError as exc:
        raise VerificationError(f"Malformed or truncated {label}: {exc.msg}") from exc


# ---------------------------------------------------------------------------
# Argv parsing helpers (systemd ExecStart + Windows CommandLineToArgvW style)
# ---------------------------------------------------------------------------

_SYSTEMD_BLOCK_RE = re.compile(r"^\s*\{\s*(.*)\s*\}\s*$")
_SYSTEMD_FIELD_RE = re.compile(r"^\s*([a-zA-Z0-9_]+)\[\]=(.*)\s*$")


def _split_systemd_argv_body(body: str) -> list[str]:
    """Split systemd ExecStart argv[]= payload using POSIX-like shell rules."""
    lex = shlex.shlex(body, posix=True)
    lex.whitespace_split = True
    lex.commenters = ""
    try:
        tokens = list(lex)
    except ValueError as exc:
        raise VerificationError(f"Malformed ExecStart argv quoting: {exc}") from exc
    if not tokens:
        raise VerificationError("ExecStart argv is empty")
    return tokens


def parse_systemd_exec_start(raw: str) -> tuple[str | None, list[str]]:
    """Parse systemd `ExecStart=` value into (declared_path_or_None, argv).

    Supports both:
      1. Structured `systemctl show` format:
         `{ path=/usr/bin/python3 ; argv[]=/usr/bin/python3 /opt/app/s.py ; ... }`
      2. Plain command-line format:
         `/usr/bin/python3 /opt/app/s.py --flag value`
    Rejects empty values, multiple chained `{ ... } { ... }` commands, or
    inconsistent `path=` vs `argv[0]`.
    """
    value = raw.strip()
    if not value:
        raise VerificationError("ExecStart is empty")

    if value.startswith("{"):
        if value.count("{") != 1 or value.count("}") != 1 or not value.endswith("}"):
            raise VerificationError("ExecStart must contain exactly one command block")
        match = _SYSTEMD_BLOCK_RE.match(value)
        if not match:
            raise VerificationError("Malformed structured ExecStart block")
        inner = match.group(1)
        fields: list[str] = []
        buf: list[str] = []
        in_quote: str | None = None
        escaped = False
        for ch in inner:
            if escaped:
                buf.append(ch)
                escaped = False
                continue
            if ch == "\\" and in_quote != "'":
                buf.append(ch)
                escaped = True
                continue
            if ch in ('"', "'"):
                if in_quote == ch:
                    in_quote = None
                elif in_quote is None:
                    in_quote = ch
                buf.append(ch)
                continue
            if ch == ";" and in_quote is None:
                part = "".join(buf).strip()
                if part:
                    fields.append(part)
                buf = []
                continue
            buf.append(ch)
        if in_quote is not None:
            raise VerificationError("Unterminated quote in structured ExecStart block")
        tail = "".join(buf).strip()
        if tail:
            fields.append(tail)

        declared_path: str | None = None
        argv_raw: str | None = None
        for entry in fields:
            if entry.startswith("path="):
                if declared_path is not None:
                    raise VerificationError("Duplicate path= in ExecStart block")
                declared_path = entry[len("path="):].strip()
            else:
                m_field = _SYSTEMD_FIELD_RE.match(entry)
                if m_field and m_field.group(1) == "argv":
                    if argv_raw is not None:
                        raise VerificationError("Duplicate argv[]= in ExecStart block")
                    argv_raw = m_field.group(2).strip()
        if not declared_path:
            raise VerificationError("Structured ExecStart block missing path=")
        if not argv_raw:
            raise VerificationError("Structured ExecStart block missing argv[]=")
        argv = _split_systemd_argv_body(argv_raw)
        if argv[0] != declared_path:
            raise VerificationError(
                f"ExecStart path={declared_path!r} does not match argv[0]={argv[0]!r}"
            )
        return declared_path, argv

    argv = _split_systemd_argv_body(value)
    return None, argv


def parse_windows_args(raw: str) -> list[str]:
    """Split Windows command-line arguments using CommandLineToArgvW rules.

    Preserves literal backslashes in Windows paths (e.g. `C:\\LDW\\relay.py`).
    """
    if not isinstance(raw, str):
        raise VerificationError("Actions.Arguments must be a string")
    if not raw.strip():
        return []

    args: list[str] = []
    i = 0
    n = len(raw)
    while i < n:
        while i < n and raw[i] in (" ", "\t"):
            i += 1
        if i >= n:
            break
        buf: list[str] = []
        in_quotes = False
        while i < n:
            ch = raw[i]
            if ch == "\\":
                bs_count = 0
                while i < n and raw[i] == "\\":
                    bs_count += 1
                    i += 1
                if i < n and raw[i] == '"':
                    buf.append("\\" * (bs_count // 2))
                    if bs_count % 2 == 1:
                        buf.append('"')
                        i += 1
                    else:
                        in_quotes = not in_quotes
                        i += 1
                else:
                    buf.append("\\" * bs_count)
                continue
            if ch == '"':
                if in_quotes and i + 1 < n and raw[i + 1] == '"':
                    buf.append('"')
                    i += 2
                    continue
                in_quotes = not in_quotes
                i += 1
                continue
            if ch in (" ", "\t") and not in_quotes:
                break
            buf.append(ch)
            i += 1
        if in_quotes:
            raise VerificationError("Unterminated quote in Windows Actions.Arguments")
        args.append("".join(buf))
    return args


def _is_pinned_path(path: str, expected_checkout: str | None) -> bool:
    """Validate path is absolute, traversal-free, and matches expected_checkout if given."""
    if not path or not isinstance(path, str):
        return False
    if "\x00" in path or "\n" in path or "\r" in path:
        return False
    parts = re.split(r"[\\/]+", path)
    if ".." in parts:
        return False
    if expected_checkout is not None:
        return path == expected_checkout
    return True


def _is_abs_linux_path(path: str) -> bool:
    return isinstance(path, str) and path.startswith("/") and ".." not in path.split("/")


def _is_abs_windows_path(path: str) -> bool:
    if not isinstance(path, str) or ".." in re.split(r"[\\/]+", path):
        return False
    return bool(re.match(r"^[A-Za-z]:\\", path)) or path.startswith("\\\\")


# ---------------------------------------------------------------------------
# Linux systemd --user parser & exact-match verifier
# ---------------------------------------------------------------------------

def parse_systemd_show(raw: str) -> dict[str, str]:
    """Parse `systemctl --user show` KEY=VALUE output, rejecting duplicate keys."""
    if not raw or not raw.strip():
        raise VerificationError("systemd show output is empty")
    kv: dict[str, str] = {}
    for line_no, line in enumerate(raw.splitlines(), start=1):
        if not line.strip():
            continue
        if "=" not in line:
            raise VerificationError(
                f"Malformed systemd show line {line_no}: missing '='"
            )
        key, value = line.split("=", 1)
        if not key or key != key.strip():
            raise VerificationError(
                f"Malformed systemd show key on line {line_no}: {key!r}"
            )
        if key in kv:
            raise VerificationError(f"Duplicate systemd property: {key!r}")
        kv[key] = value
    if not kv:
        raise VerificationError("No systemd properties found")
    return kv


def verify_linux_unit(
    raw: str,
    *,
    expected_id: str,
    expected_fragment_path: str,
    expected_working_directory: str,
    expected_user: str,
    expected_exec_argv: list[str],
    expected_checkout: str | None = None,
    disposition: str = "stopped",
) -> CheckResult:
    """Verify exact Linux systemd --user unit identity and disposition."""
    errors: list[str] = []
    if disposition not in VALID_DISPOSITIONS:
        return CheckResult("linux_unit", False, disposition, (f"Invalid disposition: {disposition!r}",))

    if not expected_exec_argv or not all(isinstance(a, str) and a for a in expected_exec_argv):
        return CheckResult("linux_unit", False, disposition, ("expected_exec_argv must be a non-empty list of strings",))

    try:
        kv = parse_systemd_show(raw)
    except VerificationError as exc:
        return CheckResult("linux_unit", False, disposition, (str(exc),))

    required_keys = (
        "Id",
        "FragmentPath",
        "ActiveState",
        "SubState",
        "UnitFileState",
        "WorkingDirectory",
        "User",
        "ExecStart",
    )
    for key in required_keys:
        if key not in kv:
            errors.append(f"Missing required systemd property: {key}")

    if "Id" in kv and kv["Id"] != expected_id:
        errors.append(f"Id mismatch: got {kv['Id']!r}, expected {expected_id!r}")

    if "FragmentPath" in kv:
        frag = kv["FragmentPath"]
        if not _is_abs_linux_path(frag):
            errors.append(f"FragmentPath is not a clean absolute path: {frag!r}")
        elif frag != expected_fragment_path:
            errors.append(
                f"FragmentPath mismatch: got {frag!r}, expected {expected_fragment_path!r}"
            )

    if "WorkingDirectory" in kv:
        wd = kv["WorkingDirectory"]
        if not _is_abs_linux_path(wd):
            errors.append(f"WorkingDirectory is not a clean absolute path: {wd!r}")
        elif wd != expected_working_directory:
            errors.append(
                f"WorkingDirectory mismatch: got {wd!r}, expected {expected_working_directory!r}"
            )
        if not _is_pinned_path(wd, expected_checkout):
            errors.append(
                f"WorkingDirectory does not match pinned checkout {expected_checkout!r}: {wd!r}"
            )

    if "User" in kv and kv["User"] != expected_user:
        errors.append(f"User mismatch: got {kv['User']!r}, expected {expected_user!r}")

    parsed_path: str | None = None
    parsed_argv: list[str] = []
    if "ExecStart" in kv:
        try:
            parsed_path, parsed_argv = parse_systemd_exec_start(kv["ExecStart"])
            if not _is_abs_linux_path(parsed_argv[0]):
                errors.append(
                    f"ExecStart executable is not a clean absolute path: {parsed_argv[0]!r}"
                )
            if parsed_argv != list(expected_exec_argv):
                errors.append(
                    f"ExecStart argv mismatch (got_len={len(parsed_argv)}, expected_len={len(expected_exec_argv)}, values redacted)"
                )
            if expected_checkout is not None:
                if not any(
                    tok.startswith(expected_checkout.rstrip("/") + "/") or tok == expected_checkout
                    for tok in parsed_argv
                ):
                    errors.append(
                        f"ExecStart argv does not reference pinned checkout {expected_checkout!r}"
                    )
        except VerificationError as exc:
            errors.append(str(exc))

    active = kv.get("ActiveState")
    sub = kv.get("SubState")
    unit_file_state = kv.get("UnitFileState")
    if disposition == "stopped":
        if active is not None and active != "inactive":
            errors.append(
                f"Expected ActiveState='inactive' for stopped disposition, got {active!r}"
            )
        if sub is not None and sub != "dead":
            errors.append(
                f"Expected SubState='dead' for stopped disposition, got {sub!r}"
            )
        if unit_file_state is not None and unit_file_state not in LINUX_STOPPED_UNIT_FILE_STATES:
            errors.append(
                f"Expected UnitFileState in {sorted(LINUX_STOPPED_UNIT_FILE_STATES)}, got {unit_file_state!r}"
            )
    elif disposition == "poll_only":
        if active is not None and active != "active":
            errors.append(
                f"Expected ActiveState='active' for poll_only disposition, got {active!r}"
            )
        if sub is not None and sub != "running":
            errors.append(
                f"Expected SubState='running' for poll_only disposition, got {sub!r}"
            )

    details = {
        "id_matched": kv.get("Id") == expected_id,
        "fragment_path_matched": kv.get("FragmentPath") == expected_fragment_path,
        "working_directory_matched": kv.get("WorkingDirectory") == expected_working_directory,
        "user_matched": kv.get("User") == expected_user,
        "active_state": active,
        "sub_state": sub,
        "unit_file_state": unit_file_state,
        "exec_path_matched": parsed_path == expected_exec_argv[0] if parsed_path is not None else False,
        "exec_argv_matched": parsed_argv == list(expected_exec_argv),
        "exec_argv_len": len(parsed_argv),
    }
    return CheckResult("linux_unit", len(errors) == 0, disposition, tuple(errors), details)


# ---------------------------------------------------------------------------
# Windows Scheduled Task JSON verifier
# ---------------------------------------------------------------------------

def verify_windows_task(
    raw: str,
    *,
    expected_task_name: str,
    expected_task_path: str,
    expected_principal: str,
    expected_execute: str,
    expected_arguments_argv: list[str],
    expected_working_directory: str,
    expected_checkout: str | None = None,
    disposition: str = "stopped",
) -> CheckResult:
    """Verify exact Windows Scheduled Task identity, action vector, and disposition."""
    errors: list[str] = []
    if disposition not in VALID_DISPOSITIONS:
        return CheckResult("windows_task", False, disposition, (f"Invalid disposition: {disposition!r}",))

    try:
        data = loads_strict_json(raw, label="Windows Scheduled Task JSON")
    except VerificationError as exc:
        return CheckResult("windows_task", False, disposition, (str(exc),))

    if not isinstance(data, dict):
        return CheckResult("windows_task", False, disposition, ("Windows Scheduled Task JSON must be an object",))

    for field_name in ("TaskName", "TaskPath", "State", "Principal", "Actions", "Triggers"):
        if field_name not in data:
            errors.append(f"Missing required field: {field_name}")

    if "TaskName" in data and data["TaskName"] != expected_task_name:
        errors.append(
            f"TaskName mismatch: got {data['TaskName']!r}, expected {expected_task_name!r}"
        )
    if "TaskPath" in data and data["TaskPath"] != expected_task_path:
        errors.append(
            f"TaskPath mismatch: got {data['TaskPath']!r}, expected {expected_task_path!r}"
        )

    principal = data.get("Principal")
    principal_user_id: str | None = None
    if "Principal" in data:
        if not isinstance(principal, dict) or "UserId" not in principal:
            errors.append("Principal.UserId is missing or malformed")
        else:
            principal_user_id = principal["UserId"]
            if not isinstance(principal_user_id, str) or principal_user_id != expected_principal:
                errors.append(
                    f"Principal.UserId mismatch: got {principal_user_id!r}, expected {expected_principal!r}"
                )

    actions = data.get("Actions")
    exec_val: str | None = None
    wd_val: str | None = None
    parsed_argv: list[str] = []
    if "Actions" in data:
        if not isinstance(actions, list) or len(actions) != 1 or not isinstance(actions[0], dict):
            errors.append("Actions must be a list containing exactly one action object")
        else:
            action = actions[0]
            for a_field in ("Execute", "Arguments", "WorkingDirectory"):
                if a_field not in action:
                    errors.append(f"Missing required field: Actions[0].{a_field}")
            if not _is_abs_windows_path(expected_execute):
                errors.append(
                    f"expected_execute must be a clean absolute Windows path (unresolved executable rejected): {expected_execute!r}"
                )
            if "Execute" in action:
                exec_val = action["Execute"]
                if not isinstance(exec_val, str) or not exec_val:
                    errors.append("Actions[0].Execute must be a non-empty string")
                elif not _is_abs_windows_path(exec_val):
                    errors.append(
                        f"Actions[0].Execute must be a clean absolute Windows path (unresolved executable rejected): {exec_val!r}"
                    )
                elif exec_val != expected_execute:
                    errors.append(
                        f"Actions[0].Execute mismatch: got {exec_val!r}, expected {expected_execute!r}"
                    )
            if "Arguments" in action:
                arg_raw = action["Arguments"]
                if not isinstance(arg_raw, str):
                    errors.append("Actions[0].Arguments must be a string")
                else:
                    try:
                        parsed_argv = parse_windows_args(arg_raw)
                        if parsed_argv != list(expected_arguments_argv):
                            errors.append(
                                f"Actions[0].Arguments argv mismatch (got_len={len(parsed_argv)}, expected_len={len(expected_arguments_argv)}, values redacted)"
                            )
                    except VerificationError as exc:
                        errors.append(str(exc))
            if "WorkingDirectory" in action:
                wd_val = action["WorkingDirectory"]
                if not isinstance(wd_val, str) or not _is_abs_windows_path(wd_val):
                    errors.append(
                        f"Actions[0].WorkingDirectory is not a clean absolute Windows path: {wd_val!r}"
                    )
                elif wd_val != expected_working_directory:
                    errors.append(
                        f"Actions[0].WorkingDirectory mismatch: got {wd_val!r}, expected {expected_working_directory!r}"
                    )
                if isinstance(wd_val, str) and not _is_pinned_path(wd_val, expected_checkout):
                    errors.append(
                        f"Actions[0].WorkingDirectory does not match pinned checkout {expected_checkout!r}: {wd_val!r}"
                    )

    triggers = data.get("Triggers")
    trigger_states: list[bool] = []
    if "Triggers" in data:
        if not isinstance(triggers, list) or len(triggers) == 0:
            errors.append("Triggers must be a non-empty list")
        else:
            for idx, trig in enumerate(triggers):
                if not isinstance(trig, dict) or not isinstance(trig.get("Enabled"), bool):
                    errors.append(f"Triggers[{idx}].Enabled must be a strict boolean")
                else:
                    trigger_states.append(trig["Enabled"])

    state = data.get("State")
    if not isinstance(state, str) or not state:
        errors.append(
            f"State must be a non-empty string for {disposition!r} disposition, got {state!r}"
        )
    elif disposition == "stopped":
        if state != "Disabled":
            errors.append(
                f"Expected State='Disabled' for stopped disposition, got {state!r}"
            )
        if trigger_states and any(trigger_states):
            errors.append(
                f"Expected all triggers Enabled=False for stopped disposition, got {trigger_states!r}"
            )
    elif disposition == "poll_only":
        if state != "Running":
            errors.append(
                f"Expected State='Running' for poll_only disposition, got {state!r}"
            )
        if trigger_states and not any(trigger_states):
            errors.append(
                "Expected at least one trigger Enabled=True for poll_only disposition"
            )

    details = {
        "task_name_matched": data.get("TaskName") == expected_task_name,
        "task_path_matched": data.get("TaskPath") == expected_task_path,
        "state": state if isinstance(state, str) else None,
        "principal_matched": principal_user_id == expected_principal,
        "execute_matched": exec_val == expected_execute,
        "arguments_argv_matched": parsed_argv == list(expected_arguments_argv),
        "arguments_argv_len": len(parsed_argv),
        "working_directory_matched": wd_val == expected_working_directory,
        "trigger_enabled_states": trigger_states,
    }
    return CheckResult("windows_task", len(errors) == 0, disposition, tuple(errors), details)


# ---------------------------------------------------------------------------
# Canonical env parser & strict --check-config / /health JSON verifiers
# ---------------------------------------------------------------------------

def verify_env_content(
    raw: str,
    *,
    key: str = EXPECTED_WEBHOOK_ENV_KEY,
    expected_value: str = "0",
) -> CheckResult:
    """Verify exactly one canonical `KEY=VALUE` line exists without aliases.

    Rejects:
      - missing key
      - duplicate lines (even with identical values)
      - `export KEY=VALUE` aliases
      - leading/trailing whitespace on the line or around `=`
      - case-variant aliases (e.g. `grokbot_webhook_enabled=0`)
      - ambiguous/non-canonical values (anything other than exact `expected_value`,
        and rejects values not in `{"0", "1"}`)
    Never logs unrelated env file contents or secrets.
    """
    errors: list[str] = []
    if expected_value not in {"0", "1"}:
        return CheckResult(
            "env",
            False,
            errors=(f"expected_value must be '0' or '1', got {expected_value!r}",),
        )

    canonical_matches: list[tuple[int, str]] = []
    alias_lines: list[int] = []

    for line_no, line in enumerate(raw.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "=" not in stripped:
            continue

        is_export = bool(re.match(r"^export\s+", stripped))
        candidate = re.sub(r"^export\s+", "", stripped) if is_export else stripped
        lhs, rhs = candidate.split("=", 1)

        if lhs.strip().lower() == key.lower():
            if is_export:
                alias_lines.append(line_no)
                errors.append(f"Line {line_no}: non-canonical 'export ' alias for {key}")
            elif line != line.strip():
                alias_lines.append(line_no)
                errors.append(f"Line {line_no}: leading/trailing whitespace on {key} line")
            elif lhs != key:
                alias_lines.append(line_no)
                errors.append(f"Line {line_no}: non-canonical key formatting for {key}")
            else:
                canonical_matches.append((line_no, rhs))

    if len(canonical_matches) == 0 and not alias_lines:
        errors.append(f"Missing canonical {key} line")
    elif len(canonical_matches) > 1:
        line_nums = [ln for ln, _ in canonical_matches]
        errors.append(f"Duplicate {key} entries on lines {line_nums}")
    elif len(canonical_matches) == 1:
        ln, val = canonical_matches[0]
        if val != expected_value:
            if val in {"0", "1"}:
                errors.append(
                    f"Line {ln}: {key} value mismatch (expected {expected_value!r}, got {val!r})"
                )
            else:
                errors.append(
                    f"Line {ln}: ambiguous/non-canonical value for {key} (must be exact '0' or '1')"
                )

    return CheckResult(
        "env",
        len(errors) == 0,
        errors=tuple(errors),
        details={
            "key": key,
            "canonical_match_count": len(canonical_matches),
            "alias_line_count": len(alias_lines),
            "expected_value": expected_value,
        },
    )


def verify_check_config_json(raw: str) -> CheckResult:
    """Validate strict `--check-config` JSON (`status == 'OK'` and `enabled is False`)."""
    errors: list[str] = []
    try:
        data = loads_strict_json(raw, label="check-config JSON")
    except VerificationError as exc:
        return CheckResult("check_config", False, errors=(str(exc),))

    if not isinstance(data, dict):
        return CheckResult("check_config", False, errors=("check-config JSON must be an object",))

    status = data.get("status")
    enabled = data.get("enabled")
    if status != "OK":
        errors.append(f"Expected status=='OK', got {status!r}")
    if enabled is not False:
        errors.append(f"Expected strict boolean enabled===False, got {enabled!r} ({type(enabled).__name__})")

    return CheckResult(
        "check_config",
        len(errors) == 0,
        errors=tuple(errors),
        details={"status": status, "enabled": enabled},
    )


def verify_health_json(raw: str, *, disposition: str = "poll_only") -> CheckResult:
    """Validate untruncated `poll_only` `/health` JSON response."""
    errors: list[str] = []
    if disposition not in VALID_DISPOSITIONS:
        return CheckResult("health", False, disposition, (f"Invalid disposition: {disposition!r}",))

    if disposition == "stopped":
        return CheckResult(
            "health",
            False,
            disposition,
            ("Live /health response is invalid under disposition='stopped'; require stopped process/socket proof instead.",),
        )

    try:
        data = loads_strict_json(raw, label="/health JSON")
    except VerificationError as exc:
        return CheckResult("health", False, disposition, (str(exc),))

    if not isinstance(data, dict):
        return CheckResult("health", False, disposition, ("/health JSON must be an object",))

    ok_val = data.get("ok")
    status = data.get("status")
    wake_authority = data.get("wake_authority")

    if ok_val is not True:
        errors.append(f"Expected strict boolean ok===True, got {ok_val!r} ({type(ok_val).__name__})")
    if status != "READY_READ_ONLY":
        errors.append(f"Expected status=='READY_READ_ONLY', got {status!r}")
    if wake_authority != "NONE":
        errors.append(f"Expected wake_authority=='NONE', got {wake_authority!r}")

    return CheckResult(
        "health",
        len(errors) == 0,
        disposition,
        tuple(errors),
        details={
            "ok": ok_val,
            "status": status,
            "wake_authority": wake_authority,
        },
    )


# ---------------------------------------------------------------------------
# CLI entrypoint
# ---------------------------------------------------------------------------

def _read_source(path_str: str) -> str:
    if path_str == "-":
        return sys.stdin.read()
    return Path(path_str).read_text(encoding="utf-8")


def _format_table(report: dict[str, Any]) -> str:
    partial_label = " PARTIAL" if report.get("partial") else ""
    lines = [
        f"ROLLOUT VERIFIER: {'PASS' if report['ok'] else 'FAIL'}{partial_label} (platform={report['platform']}, disposition={report['disposition']})"
    ]
    for chk in report["checks"]:
        badge = "PASS" if chk["ok"] else "FAIL"
        lines.append(f"  [{badge}] {chk['name']}")
        for err in chk["errors"]:
            lines.append(f"         - {err}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Exact-match native rollout identity & rollback verifier for CrewStew."
    )
    parser.add_argument("--platform", choices=("linux", "windows"), required=True)
    parser.add_argument(
        "--disposition",
        choices=("stopped", "poll_only", "identity_only"),
        default="stopped",
        help="Expected service/task disposition (default: stopped).",
    )
    parser.add_argument("--check-unit", help="Path to systemctl show output (linux) or Scheduled Task JSON (windows), or '-'.")
    parser.add_argument("--check-env", help="Path to env file to validate canonical GROKBOT_WEBHOOK_ENABLED, or '-'.")
    parser.add_argument("--check-config", help="Path to grokbot_webhook.py --check-config JSON output, or '-'.")
    parser.add_argument("--check-health", help="Path to untruncated /health JSON output, or '-'.")
    parser.add_argument("--expect-json", help="Path to JSON file containing expected exact unit/task identity fields.")
    parser.add_argument("--expected-env-value", default="0", choices=("0", "1"))
    parser.add_argument("--format", choices=("table", "json"), default="table")
    parser.add_argument("--json", action="store_true", help="Alias for --format json.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not any((args.check_unit, args.check_env, args.check_config, args.check_health)):
        parser.error("At least one of --check-unit, --check-env, --check-config, or --check-health is required.")

    fmt = "json" if args.json else args.format
    results: list[CheckResult] = []

    expect: dict[str, Any] = {}
    if args.expect_json:
        try:
            raw_exp = _read_source(args.expect_json)
            parsed_exp = loads_strict_json(raw_exp, label="--expect-json")
            if not isinstance(parsed_exp, dict):
                raise VerificationError("--expect-json must be a JSON object")
            expect = parsed_exp
        except (OSError, VerificationError) as exc:
            report = {
                "ok": False,
                "platform": args.platform,
                "disposition": args.disposition,
                "checks": [CheckResult("expect_json", False, errors=(str(exc),)).to_dict()],
            }
            print(
                json.dumps(report, sort_keys=True, ensure_ascii=True, allow_nan=False)
                if fmt == "json"
                else _format_table(report)
            )
            return 1

    if args.check_unit:
        try:
            unit_raw = _read_source(args.check_unit)
            if args.platform == "linux":
                required = ("id", "fragment_path", "working_directory", "user", "exec_argv")
                missing = [k for k in required if k not in expect]
                if missing:
                    results.append(
                        CheckResult(
                            "linux_unit",
                            False,
                            args.disposition,
                            (f"--expect-json missing required keys: {missing}",),
                        )
                    )
                else:
                    results.append(
                        verify_linux_unit(
                            unit_raw,
                            expected_id=expect["id"],
                            expected_fragment_path=expect["fragment_path"],
                            expected_working_directory=expect["working_directory"],
                            expected_user=expect["user"],
                            expected_exec_argv=expect["exec_argv"],
                            expected_checkout=expect.get("pinned_checkout"),
                            disposition=args.disposition,
                        )
                    )
            else:
                required = (
                    "task_name",
                    "task_path",
                    "principal",
                    "execute",
                    "arguments_argv",
                    "working_directory",
                )
                missing = [k for k in required if k not in expect]
                if missing:
                    results.append(
                        CheckResult(
                            "windows_task",
                            False,
                            args.disposition,
                            (f"--expect-json missing required keys: {missing}",),
                        )
                    )
                else:
                    results.append(
                        verify_windows_task(
                            unit_raw,
                            expected_task_name=expect["task_name"],
                            expected_task_path=expect["task_path"],
                            expected_principal=expect["principal"],
                            expected_execute=expect["execute"],
                            expected_arguments_argv=expect["arguments_argv"],
                            expected_working_directory=expect["working_directory"],
                            expected_checkout=expect.get("pinned_checkout"),
                            disposition=args.disposition,
                        )
                    )
        except OSError as exc:
            results.append(CheckResult(f"{args.platform}_unit", False, args.disposition, (str(exc),)))

    if args.check_env:
        try:
            env_raw = _read_source(args.check_env)
            env_expected = expect.get("env_expected_value", args.expected_env_value)
            results.append(verify_env_content(env_raw, expected_value=str(env_expected)))
        except OSError as exc:
            results.append(CheckResult("env", False, errors=(str(exc),)))

    if args.check_config:
        try:
            cfg_raw = _read_source(args.check_config)
            results.append(verify_check_config_json(cfg_raw))
        except OSError as exc:
            results.append(CheckResult("check_config", False, errors=(str(exc),)))

    if args.check_health:
        try:
            health_raw = _read_source(args.check_health)
            results.append(verify_health_json(health_raw, disposition=args.disposition))
        except OSError as exc:
            results.append(CheckResult("health", False, args.disposition, (str(exc),)))

    provided_checks = {
        name
        for name, present in (
            ("unit", bool(args.check_unit)),
            ("env", bool(args.check_env)),
            ("config", bool(args.check_config)),
            ("health", bool(args.check_health)),
        )
        if present
    }
    if args.disposition == "stopped":
        required_bundle = {"unit", "env", "config"}
        external_proof_required = ["process_socket_absence"]
    elif args.disposition == "identity_only":
        required_bundle = {"unit"}
        external_proof_required = []
    else:
        required_bundle = {"unit", "env", "config", "health"}
        external_proof_required = []
    complete_bundle = required_bundle.issubset(provided_checks) and not external_proof_required
    all_ok = all(r.ok for r in results) and len(results) > 0
    report_status = (
        "PASS_FULL" if (all_ok and complete_bundle) else ("PASS_PARTIAL" if all_ok else "FAIL")
    )
    report = {
        "ok": all_ok,
        "status": report_status,
        "platform": args.platform,
        "disposition": args.disposition,
        "complete_bundle": complete_bundle,
        "partial": not complete_bundle,
        "external_proof_required": external_proof_required,
        "checks": [r.to_dict() for r in results],
    }

    if fmt == "json":
        print(json.dumps(report, sort_keys=True, ensure_ascii=True, allow_nan=False))
    else:
        print(_format_table(report))

    if not all_ok:
        return 1
    return 0 if report_status == "PASS_FULL" else 2


if __name__ == "__main__":
    raise SystemExit(main())
