"""
SAP TC/SOD risk analysis — no Qt dependencies, pure pandas.

Entry points:
    clasificar_roles_tc(...)      → DataFrame of roles with TC criticality
    clasificar_roles_sod(...)     → DataFrame of roles with SOD conflicts
    identificar_usuarios_tc(...)  → Users holding TC-critical roles
    identificar_usuarios_sod(...) → Users holding SOD-conflicting roles
    calcular_distribucion(...)    → Summary counts
"""
from __future__ import annotations

from typing import Callable, Optional

import pandas as pd


_LEVEL_ORDER = {"Alta": 3, "Media": 2, "Baja": 1}


# ── TC analysis ───────────────────────────────────────────────────────────────

def clasificar_roles_tc(
    df_tcodes: pd.DataFrame,
    role_col: str,
    tcode_col: str,
    df_matriz: pd.DataFrame,
    mat_tipo_col: str,
    mat_nivel_col: str,
    mat_nombre_col: Optional[str],
    mat_id_col: Optional[str],
    mat_tx1_col: str,
    progress_cb: Optional[Callable[[int], None]] = None,
) -> pd.DataFrame:
    """
    Find roles that hold critical TC transactions.

    Returns DataFrame with columns:
        [role_col, 'Criticidad', 'Transacciones Críticas', 'Nivel Criticidad', 'Riesgos TC']
    """
    # Filter to TC rows only
    tc_rows = df_matriz[
        df_matriz[mat_tipo_col].astype(str).str.strip().str.upper() == "TC"
    ]

    # Build TCODE → [(id, nombre, nivel)] lookup
    tcode_risk_map: dict[str, list] = {}
    for _, row in tc_rows.iterrows():
        tx = str(row[mat_tx1_col]).strip().upper()
        if not tx or tx in ("", "NAN"):
            continue
        nivel  = _normalize_nivel(str(row[mat_nivel_col]))
        rid    = str(row[mat_id_col]).strip()    if mat_id_col    and mat_id_col    in row.index else ""
        nombre = str(row[mat_nombre_col]).strip() if mat_nombre_col and mat_nombre_col in row.index else ""
        tcode_risk_map.setdefault(tx, []).append((rid, nombre, nivel))

    # Pre-group once — avoids O(N×rows) DataFrame scans inside the loop
    _tc_norm = df_tcodes.copy()
    _tc_norm[tcode_col] = _tc_norm[tcode_col].astype(str).str.strip().str.upper()
    role_tcodes_map: dict = {
        rol: set(grp[tcode_col])
        for rol, grp in _tc_norm.groupby(role_col)
    }

    roles_unicos = list(role_tcodes_map.keys())
    total = len(roles_unicos)
    records = []

    for i, rol in enumerate(roles_unicos):
        if progress_cb and i % max(1, total // 20) == 0:
            progress_cb(10 + int((i / total) * 25))

        role_tcodes = role_tcodes_map[rol]

        matched = []
        tx_list = []
        max_lv  = 0

        for tx in role_tcodes:
            if tx in tcode_risk_map:
                for rid, nombre, nivel in tcode_risk_map[tx]:
                    label = f"[{rid}] {nombre} ({tx}, {nivel})" if rid else f"{nombre} ({tx}, {nivel})"
                    matched.append(label)
                    tx_list.append(tx)
                    lv = _LEVEL_ORDER.get(nivel, 0)
                    if lv > max_lv:
                        max_lv = lv

        records.append({
            role_col:                 rol,
            "Criticidad":             "Crítico" if matched else "No Crítico",
            "Transacciones Críticas": "; ".join(sorted(set(tx_list))),
            "Nivel Criticidad":       _level_name(max_lv),
            "Riesgos TC":             "; ".join(matched),
        })

    return pd.DataFrame(records)


# ── SOD analysis ──────────────────────────────────────────────────────────────

def clasificar_roles_sod(
    df_tcodes: pd.DataFrame,
    role_col: str,
    tcode_col: str,
    df_matriz: pd.DataFrame,
    mat_tipo_col: str,
    mat_nivel_col: str,
    mat_nombre_col: Optional[str],
    mat_id_col: Optional[str],
    mat_fn_cols: list,
    mat_tx_cols: list,
    progress_cb: Optional[Callable[[int], None]] = None,
) -> pd.DataFrame:
    """
    Find roles with SOD conflicts (access to transactions from 2+ conflicting functions).

    Returns DataFrame with columns:
        [role_col, 'SOD', 'Conflictos SOD', 'Nivel SOD']
    """
    sod_rows = df_matriz[
        df_matriz[mat_tipo_col].astype(str).str.strip().str.upper() == "SOD"
    ]

    # Pre-build risk structures: list of {id, nombre, nivel, fn_groups}
    risks = []
    for _, row in sod_rows.iterrows():
        fn_groups: dict[str, list] = {}
        for fn_col, tx_col in zip(mat_fn_cols, mat_tx_cols):
            if fn_col not in row.index or tx_col not in row.index:
                continue
            fn = str(row[fn_col]).strip()
            tx = str(row[tx_col]).strip().upper()
            if fn and tx and fn.upper() not in ("", "NAN") and tx not in ("", "NAN"):
                fn_groups.setdefault(fn, []).append(tx)

        if len(fn_groups) >= 2:
            risks.append({
                "id":       str(row[mat_id_col]).strip()     if mat_id_col    and mat_id_col    in row.index else "",
                "nombre":   str(row[mat_nombre_col]).strip() if mat_nombre_col and mat_nombre_col in row.index else "",
                "nivel":    _normalize_nivel(str(row[mat_nivel_col])),
                "fn_groups": fn_groups,
            })

    # Pre-group once — same fix as TC analysis
    _tc_norm = df_tcodes.copy()
    _tc_norm[tcode_col] = _tc_norm[tcode_col].astype(str).str.strip().str.upper()
    role_tcodes_map: dict = {
        rol: set(grp[tcode_col])
        for rol, grp in _tc_norm.groupby(role_col)
    }

    roles_unicos = list(role_tcodes_map.keys())
    total = len(roles_unicos)
    records = []

    for i, rol in enumerate(roles_unicos):
        if progress_cb and i % max(1, total // 20) == 0:
            progress_cb(40 + int((i / total) * 25))

        role_tcodes = role_tcodes_map[rol]

        conflicts = []
        max_lv    = 0

        for risk in risks:
            matched_fns: dict[str, list] = {}
            for fn, txs in risk["fn_groups"].items():
                hits = [tx for tx in txs if tx in role_tcodes]
                if hits:
                    matched_fns[fn] = hits

            if len(matched_fns) >= 2:
                detail = " | ".join(
                    f"{fn}: {', '.join(txs)}" for fn, txs in matched_fns.items()
                )
                prefix = f"[{risk['id']}] " if risk["id"] else ""
                conflicts.append(f"{prefix}{risk['nombre']} ({risk['nivel']}) — {detail}")
                lv = _LEVEL_ORDER.get(risk["nivel"], 0)
                if lv > max_lv:
                    max_lv = lv

        records.append({
            role_col:         rol,
            "SOD":            "Conflicto SOD" if conflicts else "Sin conflicto",
            "Conflictos SOD": "; ".join(conflicts),
            "Nivel SOD":      _level_name(max_lv) if conflicts else "Sin conflicto",
        })

    return pd.DataFrame(records)


# ── User identification ───────────────────────────────────────────────────────

def identificar_usuarios_tc(
    df_usuarios_roles: pd.DataFrame,
    usuarios_col: str,
    ur_roles_col: str,
    df_roles_tc: pd.DataFrame,
    rc_roles_col: str,
) -> pd.DataFrame:
    """Return users that hold at least one TC-critical role."""
    criticos = df_roles_tc[df_roles_tc["Criticidad"] == "Crítico"]
    df = df_usuarios_roles[
        df_usuarios_roles[ur_roles_col].isin(criticos[rc_roles_col])
    ].copy()

    merge_cols = [rc_roles_col, "Criticidad", "Transacciones Críticas",
                  "Nivel Criticidad", "Riesgos TC"]
    df = df.merge(
        criticos[merge_cols],
        left_on=ur_roles_col,
        right_on=rc_roles_col,
        how="left",
        suffixes=("", "_rc"),
    )
    return df[[c for c in df.columns if not c.endswith("_rc")]]


def identificar_usuarios_sod(
    df_usuarios_roles: pd.DataFrame,
    usuarios_col: str,
    ur_roles_col: str,
    df_roles_sod: pd.DataFrame,
    rc_roles_col: str,
) -> pd.DataFrame:
    """Return users that hold at least one SOD-conflicting role."""
    con_sod = df_roles_sod[df_roles_sod["SOD"] == "Conflicto SOD"]
    df = df_usuarios_roles[
        df_usuarios_roles[ur_roles_col].isin(con_sod[rc_roles_col])
    ].copy()

    merge_cols = [rc_roles_col, "SOD", "Conflictos SOD", "Nivel SOD"]
    df = df.merge(
        con_sod[merge_cols],
        left_on=ur_roles_col,
        right_on=rc_roles_col,
        how="left",
        suffixes=("", "_sod"),
    )
    return df[[c for c in df.columns if not c.endswith("_sod")]]


def identificar_usuarios_sod_completo(
    df_usuarios_roles: pd.DataFrame,
    usuarios_col: str,
    ur_roles_col: str,
    df_tcodes: pd.DataFrame,
    tc_roles_col: str,
    tcode_col: str,
    df_matriz: pd.DataFrame,
    mat_tipo_col: str,
    mat_nivel_col: str,
    mat_nombre_col: Optional[str],
    mat_id_col: Optional[str],
    mat_fn_cols: list,
    mat_tx_cols: list,
    progress_cb: Optional[Callable[[int], None]] = None,
) -> pd.DataFrame:
    """
    Detect SOD conflicts at the user level by combining transactions from ALL
    roles assigned to each user, including cross-role conflicts.

    A conflict is raised whenever a user's combined transaction set covers
    transactions from 2+ conflicting functions — even if each individual role
    is clean on its own.

    Returns one row per (user, SOD risk), with columns:
        [usuarios_col, 'Conflicto', 'Nivel SOD',
         'Transacciones Involucradas', 'Roles Involucrados', 'Detalle']
    """
    _COLS = [usuarios_col, "Conflicto", "Nivel SOD",
             "Transacciones Involucradas", "Roles Involucrados", "Detalle"]

    # ── 1. Pre-build role → tcode set ────────────────────────────────────────
    role_to_tcodes: dict = {}
    for role, grp in df_tcodes.groupby(tc_roles_col):
        role_to_tcodes[str(role)] = set(
            grp[tcode_col].astype(str).str.strip().str.upper()
        )

    # ── 2. Pre-build SOD risk structures ────────────────────────────────────
    sod_rows = df_matriz[
        df_matriz[mat_tipo_col].astype(str).str.strip().str.upper() == "SOD"
    ]
    risks = []
    for _, row in sod_rows.iterrows():
        fn_groups: dict = {}
        for fn_col, tx_col in zip(mat_fn_cols, mat_tx_cols):
            if fn_col not in row.index or tx_col not in row.index:
                continue
            fn = str(row[fn_col]).strip()
            tx = str(row[tx_col]).strip().upper()
            if fn and tx and fn.upper() not in ("", "NAN") and tx not in ("", "NAN"):
                fn_groups.setdefault(fn, []).append(tx)
        if len(fn_groups) >= 2:
            risks.append({
                "id":        str(row[mat_id_col]).strip()      if mat_id_col    and mat_id_col    in row.index else "",
                "nombre":    str(row[mat_nombre_col]).strip()  if mat_nombre_col and mat_nombre_col in row.index else "",
                "nivel":     _normalize_nivel(str(row[mat_nivel_col])),
                "fn_groups": fn_groups,
            })

    if not risks:
        return pd.DataFrame(columns=_COLS)

    # ── 3. Build user → roles mapping (one pass) ─────────────────────────────
    user_to_roles: dict = {}
    for rec in df_usuarios_roles[[usuarios_col, ur_roles_col]].itertuples(index=False):
        u = str(rec[0])
        r = str(rec[1])
        user_to_roles.setdefault(u, []).append(r)

    # ── 4. Per-user SOD detection ────────────────────────────────────────────
    total = len(user_to_roles)
    records = []

    for i, (user, roles) in enumerate(user_to_roles.items()):
        if progress_cb and i % max(1, total // 20) == 0:
            progress_cb(80 + int((i / total) * 9))

        # tcode → set of roles providing it (for this user)
        tcode_to_roles: dict = {}
        for role in roles:
            for tc in role_to_tcodes.get(role, set()):
                tcode_to_roles.setdefault(tc, set()).add(role)

        user_tcodes = set(tcode_to_roles)

        for risk in risks:
            # Which functions does this user cover?
            matched_fns: dict = {}  # fn -> (tx_hits, roles_involved)
            for fn, txs in risk["fn_groups"].items():
                hits = [tx for tx in txs if tx in user_tcodes]
                if hits:
                    involved: set = set()
                    for tx in hits:
                        involved |= tcode_to_roles[tx]
                    matched_fns[fn] = (hits, involved)

            if len(matched_fns) < 2:
                continue

            all_tx    = sorted({tx for hits, _ in matched_fns.values() for tx in hits})
            all_roles = sorted({r  for _, rls in matched_fns.values()  for r  in rls})
            detalle   = " | ".join(
                f"{fn}: {', '.join(hits)} [roles: {', '.join(sorted(rls))}]"
                for fn, (hits, rls) in matched_fns.items()
            )
            prefix = f"[{risk['id']}] " if risk["id"] else ""

            records.append({
                usuarios_col:                 user,
                "Conflicto":                  f"{prefix}{risk['nombre']}",
                "Nivel SOD":                  risk["nivel"],
                "Transacciones Involucradas": ", ".join(all_tx),
                "Roles Involucrados":         ", ".join(all_roles),
                "Detalle":                    detalle,
            })

    if not records:
        return pd.DataFrame(columns=_COLS)

    return (
        pd.DataFrame(records)
        .drop_duplicates(subset=[usuarios_col, "Conflicto"])
        .sort_values([usuarios_col, "Nivel SOD"],
                     key=lambda s: s.map({"Alta": 0, "Media": 1, "Baja": 2}).fillna(3)
                         if s.name == "Nivel SOD" else s)
        .reset_index(drop=True)
    )


# ── Distribution metrics ──────────────────────────────────────────────────────

def calcular_distribucion(
    df_roles_tc: pd.DataFrame,
    df_roles_sod: pd.DataFrame,
    df_usuarios_tc: Optional[pd.DataFrame],
    df_usuarios_sod: Optional[pd.DataFrame],
    usuarios_col: str,
) -> tuple:
    """Return (roles_tc_dist, roles_sod_dist, users_tc_dist, users_sod_dist)."""
    roles_tc_dist = df_roles_tc["Nivel Criticidad"].value_counts().reset_index()
    roles_tc_dist.columns = ["Nivel", "Roles TC"]

    roles_sod_dist = df_roles_sod["Nivel SOD"].value_counts().reset_index()
    roles_sod_dist.columns = ["Nivel", "Roles SOD"]

    users_tc_dist = pd.DataFrame(columns=["Nivel", "Usuarios TC Únicos"])
    if (df_usuarios_tc is not None and not df_usuarios_tc.empty
            and "Nivel Criticidad" in df_usuarios_tc.columns
            and usuarios_col in df_usuarios_tc.columns):
        users_tc_dist = (
            df_usuarios_tc.groupby("Nivel Criticidad")[usuarios_col]
            .nunique().reset_index()
        )
        users_tc_dist.columns = ["Nivel", "Usuarios TC Únicos"]

    users_sod_dist = pd.DataFrame(columns=["Nivel", "Usuarios SOD Únicos"])
    if (df_usuarios_sod is not None and not df_usuarios_sod.empty
            and "Nivel SOD" in df_usuarios_sod.columns
            and usuarios_col in df_usuarios_sod.columns):
        users_sod_dist = (
            df_usuarios_sod.groupby("Nivel SOD")[usuarios_col]
            .nunique().reset_index()
        )
        users_sod_dist.columns = ["Nivel", "Usuarios SOD Únicos"]

    return roles_tc_dist, roles_sod_dist, users_tc_dist, users_sod_dist


# ── Helpers ───────────────────────────────────────────────────────────────────

def _normalize_nivel(raw: str) -> str:
    """Map Spanish/English nivel variants to Alta / Media / Baja."""
    mapping = {
        "alto": "Alta", "alta": "Alta", "high": "Alta",   "a": "Alta",
        "medio": "Media", "media": "Media", "medium": "Media", "m": "Media",
        "bajo": "Baja",  "baja": "Baja",  "low": "Baja",   "b": "Baja",
    }
    return mapping.get(raw.strip().lower(), raw.strip())


def _level_name(level: int) -> str:
    return {3: "Alta", 2: "Media", 1: "Baja", 0: "No Crítico"}.get(level, "No Crítico")
