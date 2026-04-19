"""
GRC Excel exporter — writes Roles con SOD + Usuarios con SOD to one workbook.
"""
from __future__ import annotations

from datetime import datetime

import pandas as pd


# IntegrityOne Belize color palette
_C = {
    "header_bg": "003C71",
    "accent":    "0070D2",
    "alta":      "E05559",
    "media":     "E5913C",
    "baja":      "82B366",
    "white":     "FFFFFF",
    "light_row": "F7FAFF",
}


def export_grc_excel(
    df_roles_sod: pd.DataFrame,
    df_users_sod: pd.DataFrame,
    filepath,          # accepts str path OR file-like (e.g. io.BytesIO)
) -> None:
    """
    Write a styled Excel workbook with two sheets:
      Sheet 1 — Roles con SOD
      Sheet 2 — Usuarios con SOD
    """
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    from openpyxl.utils import get_column_letter
    from openpyxl.utils.dataframe import dataframe_to_rows
    from openpyxl.worksheet.table import Table, TableStyleInfo
    import re

    wb = Workbook()
    _write_sheet(wb.active, "Roles con SOD", df_roles_sod)

    ws2 = wb.create_sheet("Usuarios con SOD")
    _write_sheet(ws2, "Usuarios con SOD", df_users_sod)

    wb.save(filepath)


def _write_sheet(ws, title: str, df: pd.DataFrame) -> None:
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    from openpyxl.utils import get_column_letter
    from openpyxl.utils.dataframe import dataframe_to_rows
    from openpyxl.worksheet.table import Table, TableStyleInfo
    import re

    ws.title = title[:31]

    def fill(hex_color: str):
        from openpyxl.styles import PatternFill
        return PatternFill(start_color=hex_color, end_color=hex_color, fill_type="solid")

    def font(color: str = "000000", bold: bool = False, size: int = 9):
        return Font(name="Segoe UI", color=color, bold=bold, size=size)

    thin = Border(
        left=Side(style="thin", color="D0D0D0"),
        right=Side(style="thin", color="D0D0D0"),
        top=Side(style="thin", color="D0D0D0"),
        bottom=Side(style="thin", color="D0D0D0"),
    )

    # ── Header block ──────────────────────────────────────────────────────────
    ws.append([f"GRC Risk Analysis — {title}"])
    ws["A1"].font = font(_C["header_bg"], bold=True, size=14)
    ws.merge_cells(f"A1:{get_column_letter(max(len(df.columns), 5))}1")

    ws.append([f"Generado: {datetime.now().strftime('%d/%m/%Y %H:%M')}"])
    ws["A2"].font = font(bold=False, size=8)
    ws.append([f"Total registros: {len(df):,}"])
    ws["A3"].font = font(bold=False, size=8)
    ws.append([])

    DATA_START = 5

    # ── Data rows ─────────────────────────────────────────────────────────────
    for r_idx, row_data in enumerate(dataframe_to_rows(df, index=False, header=True), DATA_START):
        for c_idx, value in enumerate(row_data, 1):
            cell = ws.cell(row=r_idx, column=c_idx, value=value)
            cell.border = thin

            if r_idx == DATA_START:
                cell.font = font(_C["white"], bold=True)
                cell.fill = fill(_C["header_bg"])
                cell.alignment = Alignment(horizontal="center", vertical="center",
                                           wrap_text=True)
            else:
                cell.font = font()
                cell.alignment = Alignment(wrap_text=True, vertical="top")
                if r_idx % 2 == 0:
                    cell.fill = fill(_C["light_row"])

    # ── Column widths ─────────────────────────────────────────────────────────
    for col_idx in range(1, ws.max_column + 1):
        letter = get_column_letter(col_idx)
        max_len = max(
            (len(str(ws.cell(row=r, column=col_idx).value or ""))
             for r in range(1, ws.max_row + 1)),
            default=10,
        )
        ws.column_dimensions[letter].width = min((max_len + 2) * 1.1, 55)

    # ── Excel Table ───────────────────────────────────────────────────────────
    if len(df) > 0:
        last_row = len(df) + DATA_START
        last_col = get_column_letter(len(df.columns))
        safe = re.sub(r"[^A-Za-z0-9_]", "_", title)[:255]
        tab = Table(displayName=safe, ref=f"A{DATA_START}:{last_col}{last_row}")
        tab.tableStyleInfo = TableStyleInfo(
            name="TableStyleMedium9",
            showRowStripes=True, showFirstColumn=False,
            showLastColumn=False, showColumnStripes=False,
        )
        ws.add_table(tab)
