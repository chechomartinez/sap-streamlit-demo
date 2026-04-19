"""
Auto-detection of SAP table columns by alias matching.

Normalization pipeline:  lowercase → strip accents → remove spaces/underscores/hyphens
Confidence: "high" if exactly one alias matches, "low" if multiple candidates or zero.
"""
import re
import unicodedata
from typing import Optional


# ── Normalizer ────────────────────────────────────────────────────────────────

def _norm(name: str) -> str:
    name = name.lower().strip()
    name = unicodedata.normalize("NFD", name)
    name = "".join(c for c in name if unicodedata.category(c) != "Mn")
    name = re.sub(r"[\s_\-]", "", name)
    return name


# ── Alias tables ──────────────────────────────────────────────────────────────

# AGR_USERS — User column (UNAME)
_AGRUSERS_USER = {
    "uname", "bname", "user", "username",
    "usuario", "nombreusuario", "idusuario", "login",
}

# AGR_USERS — Role column (AGR_NAME)
_AGRUSERS_ROLE = {
    "agrname", "role", "rol", "roles", "nombrerol",
}

# AGR_TCODES — Role column (AGR_NAME)
_AGRTCODES_ROLE = {
    "agrname", "role", "rol", "roles", "nombrerol",
}

# AGR_TCODES — Transaction code column (TCODE)
_AGRTCODES_TCODE = {
    "tcode", "transcode", "transaccion", "codigotx",
    "tx", "transactioncode", "codigo",
}

# Matriz — Tipo de Riesgo column
_MAT_TIPO = {"tipoderiesgo", "tipo", "risktype", "tiporiesgo"}

# Matriz — Nivel column (Alto/Medio/Bajo)
_MAT_NIVEL = {"nivel", "level", "criticidad", "nivelriesgo", "nivelderiesgo"}

# Matriz — Nombre del riesgo column
_MAT_NOMBRE = {"nombredelriesgo", "nombreriesgo", "nombre", "riskname"}

# Matriz — ID Riesgo column
_MAT_ID = {"idriesgo", "id", "idrisgo", "riskid", "nriesgo", "numeroriesgo"}


# ── Core matcher ──────────────────────────────────────────────────────────────

def _match(columns: list, aliases: set) -> tuple:
    """
    Find which column in *columns* matches *aliases* after normalization.

    Returns (column_name | None, confidence).
    confidence = "high"  → exactly one match
    confidence = "low"   → zero or multiple matches
    """
    hits = [col for col in columns if _norm(col) in aliases]
    if len(hits) == 1:
        return hits[0], "high"
    if len(hits) > 1:
        for alias in sorted(aliases):
            for col in hits:
                if _norm(col) == alias:
                    return col, "low"
        return hits[0], "low"
    return None, "low"


# ── Public API ────────────────────────────────────────────────────────────────

def detect_agr_users_columns(df) -> dict:
    """
    Detect user / role columns in an AGR_USERS extract.

    Returns:
        {
            "user": (matched_col | None, "high" | "low"),
            "role": (matched_col | None, "high" | "low"),
        }
    """
    cols = df.columns.tolist()
    return {
        "user": _match(cols, _AGRUSERS_USER),
        "role": _match(cols, _AGRUSERS_ROLE),
    }


def detect_agr_tcodes_columns(df) -> dict:
    """
    Detect AGR_NAME (role) and TCODE columns in an AGR_TCODES extract.

    Returns:
        {
            "role":  (matched_col | None, "high" | "low"),
            "tcode": (matched_col | None, "high" | "low"),
        }
    """
    cols = df.columns.tolist()
    return {
        "role":  _match(cols, _AGRTCODES_ROLE),
        "tcode": _match(cols, _AGRTCODES_TCODE),
    }


def detect_matriz_riesgo_columns(df) -> dict:
    """
    Detect columns in the TC/SOD risk matrix.

    Returns a dict with keys:
        tipo, nivel, nombre, id,
        funcion_1, funcion_2, funcion_3,
        transaccion_1, transaccion_2, transaccion_3
    Each value is (matched_col | None, "high" | "low").
    """
    cols = df.columns.tolist()

    result = {
        "tipo":   _match(cols, _MAT_TIPO),
        "nivel":  _match(cols, _MAT_NIVEL),
        "nombre": _match(cols, _MAT_NOMBRE),
        "id":     _match(cols, _MAT_ID),
    }

    for i in range(1, 4):
        si = str(i)
        fn_aliases = {f"funcion{si}", f"function{si}", f"fn{si}", f"func{si}"}
        tx_aliases = {
            f"transaccion{si}", f"transaction{si}",
            f"tcode{si}", f"tx{si}", f"transacion{si}",
        }
        result[f"funcion_{i}"]     = _match(cols, fn_aliases)
        result[f"transaccion_{i}"] = _match(cols, tx_aliases)

    return result


# ── Legacy (kept for backward compatibility) ──────────────────────────────────

def detect_agr1251_columns(df) -> dict:
    """Detect role / authorization-object / value columns in an AGR_1251 extract."""
    _AGR1251_ROLE   = {"agrname", "role", "rol", "singlerole", "roles", "nombrerol"}
    _AGR1251_OBJECT = {"object", "objct", "authobject", "objeto", "objetoautorizacion", "objaut"}
    _AGR1251_VALUE  = {"low", "value", "fieldvalue", "tcode", "tcd", "valor", "transaccion", "codigotx", "tx"}
    cols = df.columns.tolist()
    return {
        "role":   _match(cols, _AGR1251_ROLE),
        "object": _match(cols, _AGR1251_OBJECT),
        "value":  _match(cols, _AGR1251_VALUE),
    }
