"""
GRC Risk Engine — pure pandas, no Qt.

Entry points:
  detect_agr1251_cols(df)   → column-name dict
  detect_agrusers_cols(df)  → column-name dict
  detect_matrix_cols(df)    → column-name dict
  run_grc_analysis(...)     → (df_roles_sod, df_users_sod)
"""
from __future__ import annotations

import re
import unicodedata
from collections import defaultdict
from typing import Callable, Optional

import pandas as pd


# ── Normalizers ───────────────────────────────────────────────────────────────

def _norm(s: str) -> str:
    """Standard normalizer (shared with column_detector)."""
    s = s.lower().strip()
    s = unicodedata.normalize("NFD", s)
    s = "".join(c for c in s if unicodedata.category(c) != "Mn")
    return re.sub(r"[\s_\-]", "", s)


def _norm_grc(s: str) -> str:
    """Aggressive normalizer: also removes dots, slashes, commas."""
    s = s.lower().strip()
    s = unicodedata.normalize("NFD", s)
    s = "".join(c for c in s if unicodedata.category(c) != "Mn")
    return re.sub(r"[\s_\-./\\|,]", "", s)


def _match(columns: list, aliases: set, aggressive: bool = False) -> tuple:
    norm_fn = _norm_grc if aggressive else _norm
    hits = [c for c in columns if norm_fn(c) in aliases]
    if len(hits) == 1:
        return hits[0], "high"
    if len(hits) > 1:
        for a in sorted(aliases):
            for c in hits:
                if norm_fn(c) == a:
                    return c, "low"
        return hits[0], "low"
    return None, "low"


# ── Column detection ──────────────────────────────────────────────────────────

def detect_agr1251_cols(df) -> dict:
    """
    Detect key columns in AGR_1251 extract.
    Required: role, object, field, low, high.
    """
    cols = df.columns.tolist()
    return {
        "role":   _match(cols, {"agrname", "role", "rol", "rolename"}),
        "object": _match(cols, {"object", "authobject", "objeto", "authobj"}),
        "field":  _match(cols, {"field", "campo", "fld", "fieldname"}),
        "low":    _match(cols, {"low", "valorde", "fromvalue", "desde", "lowvalue"}),
        "high":   _match(cols, {"high", "valora", "tovalue", "hasta", "highvalue"}),
    }


def detect_agrusers_cols_grc(df) -> dict:
    """Detect user/role columns in AGR_USERS extract (reuses standard aliases)."""
    cols = df.columns.tolist()
    return {
        "user": _match(cols, {"uname", "bname", "user", "usuario", "username", "login"}),
        "role": _match(cols, {"agrname", "role", "rol", "roles", "nombrerol"}),
    }


def detect_matrix_cols(df) -> dict:
    """
    Detect columns in the GRC risk matrix.

    Expected columns (Spanish):
        ID de riesgo de acceso, Función, Acción/Transaccion,
        Recurso / objeto de Autorizacion, Ext.recurso / Campo,
        Valor de, Valor a, Descripcion
    """
    cols = df.columns.tolist()

    _RISK_ID = {"idriesgodeacceso", "idriesgo", "riskid", "id", "riesgo",
                "iddeacceso", "idriesgodeacceso"}
    _FN      = {"funcion", "function", "fn", "func"}
    _ACTION  = {"acciontransaccion", "accion", "transaccion", "action",
                "tcode", "acciontransacion"}
    _OBJ     = {"recursoobjetodeautorizacion", "recursoobjeto", "objeto",
                "authobject", "recurso", "resource", "object", "authobjeto",
                "objetodeautorizacion"}
    _FIELD   = {"extrecursocampo", "campo", "field", "extrecurso", "fieldname",
                "extrecursocampo", "campodeautorizacion"}
    _FROM    = {"valorde", "desde", "low", "valuefrom", "valor", "lowvalue"}
    _TO      = {"valora", "hasta", "high", "valueto", "highvalue"}
    _DESC    = {"descripcion", "description", "desc", "nombre", "riskname",
                "nombreriesgo", "descripcin"}

    return {
        "risk_id":     _match(cols, _RISK_ID, aggressive=True),
        "function":    _match(cols, _FN,      aggressive=True),
        "action":      _match(cols, _ACTION,  aggressive=True),
        "object":      _match(cols, _OBJ,     aggressive=True),
        "field":       _match(cols, _FIELD,   aggressive=True),
        "from":        _match(cols, _FROM,    aggressive=True),
        "to":          _match(cols, _TO,      aggressive=True),
        "description": _match(cols, _DESC,    aggressive=True),
    }


# ── Value matching ────────────────────────────────────────────────────────────

def _value_covers(role_low: str, role_high: str, req_from: str, req_to: str) -> bool:
    """
    True if the role's authorized range [role_low, role_high] covers
    the required value range [req_from, req_to].

    Handles:
      - Full wildcards (*)
      - Prefix patterns (PY*)
      - Numeric ranges with leading-zero normalization
      - String lexicographic ranges
    """
    rl = (role_low  or "").strip().upper()
    rh = (role_high or "").strip().upper()
    rf = (req_from  or "").strip().upper()
    rt = (req_to    or "").strip().upper()

    # Normalize empty/NaN high to same as low
    if rh in ("", "NAN", "NONE"):
        rh = rl
    if rt in ("", "NAN", "NONE"):
        rt = rf

    # No specific value required — any auth for this (obj, field) satisfies
    if not rf or rf in ("NAN", "NONE"):
        return True

    # Role has full wildcard — covers everything
    if rl == "*":
        return True

    # Required value is full wildcard — any role value satisfies
    if rf == "*":
        return bool(rl)

    # Required is prefix pattern (e.g., "PY*")
    if rf.endswith("*"):
        prefix = rf[:-1]
        if not prefix:
            return True
        if rl == "*":
            return True
        if rl.startswith(prefix):
            return True
        # Role has broader prefix
        if rl.endswith("*") and prefix.startswith(rl[:-1]):
            return True
        # Role range covers the prefix start
        return rl <= prefix and (rh == "*" or rh > prefix)

    # Role has prefix pattern (e.g., role_low="PY*")
    if rl.endswith("*"):
        prefix = rl[:-1]
        if not prefix:
            return True
        return rf.startswith(prefix)

    # Numeric comparison — handles leading zeros ("01" == 1)
    try:
        return float(rl) <= float(rf) and float(rh) >= float(rt)
    except (ValueError, TypeError):
        pass

    # String lexicographic comparison
    return rl <= rf and rh >= rt


# ── Core analysis ─────────────────────────────────────────────────────────────

def _build_risk_structure(df_matrix: pd.DataFrame, mcols: dict) -> dict:
    """
    Parse risk matrix into hierarchy:
        {risk_id: {"description": str, "functions": {fn_name: [(obj, field, from, to)]}}}

    Only risks with >= 2 functions are kept (single-function cannot have SOD).
    """
    rid_col  = mcols["risk_id"]
    fn_col   = mcols["function"]
    obj_col  = mcols["object"]
    fld_col  = mcols["field"]
    from_col = mcols["from"]
    to_col   = mcols["to"]
    desc_col = mcols.get("description")

    risks: dict = {}

    for _, row in df_matrix.iterrows():
        rid  = str(row[rid_col]).strip()
        fn   = str(row[fn_col]).strip()
        obj  = str(row[obj_col]).strip().upper()
        fld  = str(row[fld_col]).strip().upper()
        fv   = str(row[from_col]).strip().upper()
        tv   = str(row[to_col]).strip().upper() if to_col and to_col in row.index else fv
        desc = str(row[desc_col]).strip() if desc_col and desc_col in row.index else ""

        if not rid or rid in ("", "NAN") or not fn or fn in ("", "NAN"):
            continue
        if not obj or obj in ("", "NAN"):
            continue

        if rid not in risks:
            risks[rid] = {"description": "", "functions": {}}
        if not risks[rid]["description"] and desc:
            risks[rid]["description"] = desc
        risks[rid]["functions"].setdefault(fn, []).append((obj, fld, fv, tv))

    return {rid: d for rid, d in risks.items() if len(d["functions"]) >= 2}


def _build_role_auth_map(df_agr1251: pd.DataFrame, acols: dict) -> dict:
    """
    Build efficient role authorization lookup:
        {role: {(object, field): [(low, high), ...]}}

    Optimized for 1M+ rows using vectorized column extraction.
    """
    rc = acols["role"]
    oc = acols["object"]
    fc = acols["field"]
    lc = acols["low"]
    hc = acols["high"]

    # Select and normalize only needed columns
    df = df_agr1251[[rc, oc, fc, lc, hc]].copy()
    df[rc] = df[rc].astype(str).str.strip()
    df[oc] = df[oc].astype(str).str.strip().str.upper()
    df[fc] = df[fc].astype(str).str.strip().str.upper()
    df[lc] = df[lc].astype(str).str.strip().str.upper()
    df[hc] = df[hc].astype(str).str.strip().str.upper()

    # Drop rows with empty objects (e.g., header/separator rows)
    df = df[(df[oc] != "") & (df[oc] != "NAN") & (df[oc] != "NONE")]

    # Vectorized extraction for speed
    roles  = df[rc].values
    objs   = df[oc].values
    fields = df[fc].values
    lows   = df[lc].values
    highs  = df[hc].values

    role_auth_map: dict = defaultdict(lambda: defaultdict(list))
    for i in range(len(df)):
        role_auth_map[roles[i]][(objs[i], fields[i])].append((lows[i], highs[i]))

    return {r: dict(auths) for r, auths in role_auth_map.items()}


def _role_satisfies_function(role_auths: dict, rules: list) -> tuple:
    """
    True if role's auths cover ALL rules of one function.
    Returns (satisfied: bool, evidence: list[str]).
    """
    evidence = []
    for obj, fld, fv, tv in rules:
        key = (obj, fld)
        entries = role_auths.get(key, [])
        covering = next(
            ((lo, hi) for lo, hi in entries if _value_covers(lo, hi, fv, tv)),
            None,
        )
        if covering is None:
            return False, []
        evidence.append(f"{obj}/{fld}: {covering[0]}~{covering[1]} (req:{fv}~{tv})")
    return True, evidence


def _compute_role_fn_map(role_auth_map: dict, risks: dict,
                          progress_cb: Optional[Callable] = None) -> dict:
    """
    Pre-compute which roles satisfy which (risk_id, function).
    Returns {(risk_id, fn_name): {role: evidence_list}}.
    """
    result: dict = {}
    total_fn = sum(len(d["functions"]) for d in risks.values())
    done = 0

    for risk_id, risk_data in risks.items():
        for fn_name, rules in risk_data["functions"].items():
            required_keys = [(obj, fld) for obj, fld, _, _ in rules]

            # Quick-filter: only roles that have all required (obj, field) keys
            candidates = [
                r for r, auths in role_auth_map.items()
                if all(k in auths for k in required_keys)
            ]

            fn_roles: dict = {}
            for role in candidates:
                ok, ev = _role_satisfies_function(role_auth_map[role], rules)
                if ok:
                    fn_roles[role] = ev

            result[(risk_id, fn_name)] = fn_roles

            done += 1
            if progress_cb and total_fn > 0:
                progress_cb(20 + int((done / total_fn) * 50))

    return result


# ── Role SOD output ───────────────────────────────────────────────────────────

def _find_role_sod(role_fn_map: dict, risks: dict) -> pd.DataFrame:
    """Roles satisfying 2+ functions of the same risk."""
    records = []

    for risk_id, risk_data in risks.items():
        fn_names = list(risk_data["functions"].keys())
        desc = risk_data["description"]

        # role → list of functions it satisfies
        role_to_fns: dict = defaultdict(list)
        for fn in fn_names:
            for role in role_fn_map.get((risk_id, fn), {}):
                role_to_fns[role].append(fn)

        for role, fns_satisfied in role_to_fns.items():
            if len(fns_satisfied) < 2:
                continue

            ev_parts = []
            for fn in fns_satisfied:
                ev = role_fn_map.get((risk_id, fn), {}).get(role, [])
                ev_parts.append(f"[{fn}] " + " | ".join(ev))

            records.append({
                "Rol":                role,
                "Risk ID":            risk_id,
                "Funciones Cumplidas": ", ".join(fns_satisfied),
                "Descripcion":        desc,
                "Evidencia":          " || ".join(ev_parts),
            })

    if not records:
        return pd.DataFrame(
            columns=["Rol", "Risk ID", "Funciones Cumplidas", "Descripcion", "Evidencia"]
        )
    return (
        pd.DataFrame(records)
        .sort_values(["Risk ID", "Rol"])
        .reset_index(drop=True)
    )


# ── User SOD output ───────────────────────────────────────────────────────────

def _find_user_sod(df_agr_users: pd.DataFrame, ucols: dict,
                   role_fn_map: dict, risks: dict) -> pd.DataFrame:
    """
    Users with SOD conflicts — both role-level and cross-role:
    - User's role satisfies 2+ functions alone
    - User's multiple roles together cover 2+ functions
    """
    user_col = ucols["user"]
    role_col = ucols["role"]

    # Build user → set of roles
    user_roles: dict = defaultdict(set)
    for _, row in df_agr_users[[user_col, role_col]].iterrows():
        u = str(row[user_col]).strip()
        r = str(row[role_col]).strip()
        if u and u not in ("", "NAN"):
            user_roles[u].add(r)

    # Pre-compute fn_role_sets for fast intersection
    fn_role_sets: dict = {
        key: set(roles.keys())
        for key, roles in role_fn_map.items()
    }

    records = []

    for user, u_roles in user_roles.items():
        for risk_id, risk_data in risks.items():
            fn_names = list(risk_data["functions"].keys())
            desc = risk_data["description"]

            # For each function: which of the user's roles satisfy it?
            fn_to_user_roles: dict = {}
            for fn in fn_names:
                key = (risk_id, fn)
                satisfying = u_roles & fn_role_sets.get(key, set())
                if satisfying:
                    fn_to_user_roles[fn] = satisfying

            if len(fn_to_user_roles) < 2:
                continue

            all_roles = sorted(set().union(*fn_to_user_roles.values()))
            fn_summary = "; ".join(
                f"{fn}({', '.join(sorted(rs))})" for fn, rs in fn_to_user_roles.items()
            )
            ev_parts = []
            for fn, fn_roles in fn_to_user_roles.items():
                for role in sorted(fn_roles):
                    ev = role_fn_map.get((risk_id, fn), {}).get(role, [])
                    ev_parts.append(f"[{fn}/{role}] " + " | ".join(ev))

            records.append({
                "Usuario":            user,
                "Roles Involucrados": ", ".join(all_roles),
                "Risk ID":            risk_id,
                "Funciones Cumplidas": fn_summary,
                "Descripcion":        desc,
                "Evidencia":          " || ".join(ev_parts[:6]),
            })

    if not records:
        return pd.DataFrame(
            columns=["Usuario", "Roles Involucrados", "Risk ID",
                     "Funciones Cumplidas", "Descripcion", "Evidencia"]
        )
    return (
        pd.DataFrame(records)
        .sort_values(["Risk ID", "Usuario"])
        .reset_index(drop=True)
    )


# ── Main entry point ──────────────────────────────────────────────────────────

def run_grc_analysis(
    df_agr1251:   pd.DataFrame,
    df_agr_users: pd.DataFrame,
    df_matrix:    pd.DataFrame,
    agr1251_cols: dict,
    agr_users_cols: dict,
    matrix_cols:  dict,
    progress_cb:  Optional[Callable[[int], None]] = None,
) -> tuple:
    """
    Full GRC SoD analysis.

    Returns:
        (df_roles_sod, df_users_sod)  — DataFrames for the two output sheets.
    """
    if progress_cb:
        progress_cb(5)

    # Step 1: Parse risk matrix
    risks = _build_risk_structure(df_matrix, matrix_cols)
    if not risks:
        raise ValueError(
            "La Matriz de Riesgo no contiene riesgos con 2 o más funciones.\n"
            "Verifique que las columnas de Risk ID y Función estén correctamente detectadas."
        )
    if progress_cb:
        progress_cb(10)

    # Step 2: Build role auth map
    role_auth_map = _build_role_auth_map(df_agr1251, agr1251_cols)
    if progress_cb:
        progress_cb(18)

    # Step 3: Evaluate role-function satisfaction (most expensive step)
    role_fn_map = _compute_role_fn_map(role_auth_map, risks, progress_cb)
    if progress_cb:
        progress_cb(72)

    # Step 4: Role-level SOD
    df_roles_sod = _find_role_sod(role_fn_map, risks)
    if progress_cb:
        progress_cb(85)

    # Step 5: User-level SOD (cross-role included)
    df_users_sod = _find_user_sod(df_agr_users, agr_users_cols, role_fn_map, risks)
    if progress_cb:
        progress_cb(97)

    return df_roles_sod, df_users_sod
