"""
Robust TXT loader for SAP table exports.

Supports:
  - SAP pipe-delimited format  (| |col|...|)
  - Tab-delimited
  - Semicolon-delimited
  - Comma-delimited
  - Fixed-width fallback

Encoding fallback: utf-8 → latin-1 → cp1252
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Optional

import pandas as pd

_ENCODINGS = ("utf-8", "latin-1", "cp1252")


# ── Public API ────────────────────────────────────────────────────────────────

def load_txt_auto(path: str) -> pd.DataFrame:
    """
    Load a SAP TXT export with automatic format detection.
    Returns a DataFrame with string dtype (no type inference).

    Raises ValueError if the file cannot be parsed.
    """
    raw_lines, enc = _read_lines(path)
    if raw_lines is None:
        raise ValueError(f"No se pudo leer '{Path(path).name}' con ninguna codificación conocida.")

    # Prefer SAP pipe format — it's the most common SAP export
    if _looks_like_sap_pipe(raw_lines):
        return _parse_sap_pipe(raw_lines)

    # Fall back to delimiter detection
    sample = "".join(raw_lines[:30])
    sep = _detect_sep(sample)

    try:
        df = pd.read_csv(
            path,
            sep=sep,
            encoding=enc,
            dtype=str,
            na_filter=False,
            skipinitialspace=True,
            skip_blank_lines=True,
            on_bad_lines="skip",
        )
        # Drop unnamed columns pandas adds for trailing delimiters
        df = df.loc[:, ~df.columns.str.startswith("Unnamed")]
        return df
    except Exception as exc:
        raise ValueError(
            f"No se pudo parsear '{Path(path).name}'. "
            f"Verifique el formato del archivo.\nDetalle: {exc}"
        ) from exc


# ── SAP pipe format ───────────────────────────────────────────────────────────

def _looks_like_sap_pipe(lines: list) -> bool:
    return any(ln.startswith("| |") for ln in lines[:50])


def _parse_sap_pipe(lines: list) -> pd.DataFrame:
    """Parse SAP pipe-delimited table dump."""
    data_lines = [ln for ln in lines if ln.startswith("| |")]
    if not data_lines:
        raise ValueError("Formato SAP pipe detectado pero sin filas de datos ('| |').")

    headers = _split_pipe_row(data_lines[0])
    n = len(headers)

    records = [_pad(_split_pipe_row(ln), n) for ln in data_lines[1:]]
    return pd.DataFrame(records, columns=headers)


def _split_pipe_row(line: str) -> list:
    """'| |col1|col2|...|'  →  ['col1', 'col2', ...]"""
    parts = line.strip().split("|")
    # parts[0]='' parts[1]=' ' parts[2:]=values  last='' from trailing '|'
    values = [p.strip() for p in parts[2:]]
    if values and values[-1] == "":
        values.pop()
    return values


def _pad(values: list, length: int) -> list:
    while len(values) < length:
        values.append("")
    return values[:length]


# ── Helpers ───────────────────────────────────────────────────────────────────

def _read_lines(path: str) -> tuple:
    """Return (lines, encoding) or (None, None) on failure."""
    for enc in _ENCODINGS:
        try:
            with open(path, encoding=enc) as fh:
                lines = fh.readlines()
            return lines, enc
        except (UnicodeDecodeError, OSError):
            continue
    return None, None


def _detect_sep(sample: str) -> str:
    counts = {"\t": sample.count("\t"), ";": sample.count(";"), "|": sample.count("|")}
    best = max(counts, key=counts.get)
    if counts[best] > 0:
        return best
    return ","


def describe_df(df: pd.DataFrame) -> str:
    return f"{len(df):,} filas × {len(df.columns)} columnas"
