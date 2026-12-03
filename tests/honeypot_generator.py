import json
import os
import random
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path


def _random_past_dt(min_days: int = 2, max_days: int = 30) -> datetime:
    delta = timedelta(
        days=random.randint(min_days, max_days),
        hours=random.randint(0, 23),
        minutes=random.randint(0, 59),
    )
    return datetime.now() - delta


def _set_timestamps(file_path: str, dt: datetime) -> None:
    ts = dt.timestamp()
    os.utime(file_path, (ts, ts))


def _create_txt(path: str, title: str) -> bool:
    content = (
        f"CONFIDENTIAL - INTERNAL DRAFT\n"
        f"Document: {title}\n"
        f"Department: Operations & Planning\n"
        f"Summary:\n"
        f"- Quarterly milestone review pending sign-off.\n"
        f"- Vendor SLA renewal notes attached for internal reference.\n"
        f"- Do not distribute outside internal workspace.\n"
    )
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    with open(path, "r", encoding="utf-8") as f:
        return len(f.read()) > 0


def _create_sqlite(path: str, title: str) -> bool:
    if os.path.exists(path):
        os.remove(path)
    conn = sqlite3.connect(path)
    try:
        cur = conn.cursor()
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                reference_code TEXT NOT NULL,
                category TEXT NOT NULL,
                amount REAL NOT NULL,
                status TEXT NOT NULL
            )
            """
        )
        rows = [
            (f"{title[:6].upper()}-101", "Software Licensing", 1450.00, "Active"),
            (f"{title[:6].upper()}-102", "Infrastructure Support", 890.50, "Pending"),
            (f"{title[:6].upper()}-103", "Audit & Compliance", 2100.00, "Reviewed"),
        ]
        cur.executemany(
            "INSERT INTO records (reference_code, category, amount, status) VALUES (?, ?, ?, ?)",
            rows,
        )
        conn.commit()
    finally:
        conn.close()

    # تحقق أن قاعدة البيانات تفتح وتقرأ بشكل سليم
    conn = sqlite3.connect(path)
    try:
        count = conn.execute("SELECT COUNT(*) FROM records").fetchone()[0]
        return count == 3
    finally:
        conn.close()


def _create_docx(path: str, title: str) -> bool:
    try:
        from docx import Document  # type: ignore

        doc = Document()
        doc.add_heading(title, level=1)
        doc.add_paragraph("Prepared for internal team review. Contains operational notes and schedule drafts.")
        doc.add_paragraph("Key Action Items: Verify budget allocation, confirm vendor deliverables, archive Q4 notes.")
        doc.save(path)

        check_doc = Document(path)
        return len(check_doc.paragraphs) >= 2
    except Exception:
        # Fallback في حال عدم تثبيت python-docx: حفظ محتوى واضح قابل للقراءة
        fallback_path = path + ".txt"
        _create_txt(fallback_path, title)
        return os.path.exists(fallback_path)


def _create_xlsx(path: str, title: str) -> bool:
    try:
        import openpyxl  # type: ignore

        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "Summary"
        ws.append(["Item", "Owner", "Budget_USD", "Status"])
        ws.append(["Q4 Operations Plan", "Ops Team", 3200, "In Review"])
        ws.append(["Security Audit Prep", "Infra Team", 1750, "Scheduled"])
        ws.append(["Annual Renewal", "Finance", 4500, "Draft"])
        wb.save(path)

        check_wb = openpyxl.load_workbook(path)
        return "Summary" in check_wb.sheetnames
    except Exception:
        csv_fallback = str(Path(path).with_suffix(".csv"))
        with open(csv_fallback, "w", encoding="utf-8") as f:
            f.write("Item,Owner,Budget_USD,Status\n")
            f.write("Q4 Operations Plan,Ops Team,3200,In Review\n")
            f.write("Security Audit Prep,Infra Team,1750,Scheduled\n")
        return os.path.exists(csv_fallback)


def _create_pdf(path: str, title: str) -> bool:
    try:
        from fpdf import FPDF  # type: ignore

        pdf = FPDF()
        pdf.add_page()
        pdf.set_font("Helvetica", size=14)
        pdf.cell(0, 10, text=title, new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", size=11)
        pdf.multi_cell(
            0,
            8,
            text=(
                "Internal Project Report\n"
                "This document contains placeholder operational figures and review notes "
                "generated for system verification."
            ),
        )
        pdf.output(path)
        with open(path, "rb") as f:
            return f.read(4) == b"%PDF"
    except Exception:
        # إنشاء ملف PDF بسيط وصالح كـ fallback بدون مكتبات خارجية
        minimal_pdf = (
            b"%PDF-1.4\n"
            b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
            b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
            b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n"
            b"4 0 obj << /Length 44 >> stream\nBT /F1 12 Tf 72 720 Td (PurpleShield Decoy Report) Tj ET\nendstream endobj\n"
            b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n"
            b"xref\n0 6\n0000000000 65535 f \n0000000009 00000 n \n0000000058 00000 n \n"
            b"0000000115 00000 n \n0000000241 00000 n \n0000000335 00000 n \n"
            b"trailer << /Size 6 /Root 1 0 R >>\nstartxref\n405\n%%EOF\n"
        )
        with open(path, "wb") as f:
            f.write(minimal_pdf)
        with open(path, "rb") as f:
            return f.read(4) == b"%PDF"


def generate_honeypots(
    target_dir: str,
    registry_path: str,
    count_per_type: int = 1,
    placement_mode: str = "static",
) -> list:
    os.makedirs(target_dir, exist_ok=True)
    os.makedirs(os.path.dirname(registry_path), exist_ok=True)

    if os.path.exists(registry_path):
        with open(registry_path, "r", encoding="utf-8") as f:
            try:
                registry = json.load(f)
                if not isinstance(registry, list):
                    registry = []
            except json.JSONDecodeError:
                registry = []
    else:
        registry = []

    index_by_path = {item.get("path"): idx for idx, item in enumerate(registry)}

    templates = {
        "docx": (["Q4_Roadmap.docx", "Policy_Draft.docx", "Meeting_Minutes.docx"], _create_docx),
        "xlsx": (["Budget_Tracker.xlsx", "Inventory_Sheet.xlsx", "KPI_Summary.xlsx"], _create_xlsx),
        "pdf": (["Vendor_Contract.pdf", "Compliance_Guide.pdf", "Quarterly_Report.pdf"], _create_pdf),
        "txt": (["Project_Notes.txt", "Release_Checklist.txt", "Team_Reminders.txt"], _create_txt),
        "sqlite": (["contacts_cache.sqlite", "invoices_local.sqlite", "audit_store.sqlite"], _create_sqlite),
    }

    created_or_updated = 0

    for ext, (names, builder_fn) in templates.items():
        for i in range(count_per_type):
            filename = names[i % len(names)]
            file_path = os.path.join(target_dir, filename)
            title = Path(filename).stem.replace("_", " ")

            ok = builder_fn(file_path, title)
            if not ok or not os.path.exists(file_path):
                continue

            past_dt = _random_past_dt(3, 25)
            _set_timestamps(file_path, past_dt)

            entry = {
                "id": registry[index_by_path[file_path]]["id"]
                if file_path in index_by_path
                else f"hp_{len(registry) + 1:03d}",
                "path": file_path,
                "type": ext,
                "created_at": (
                    registry[index_by_path[file_path]].get("created_at")
                    if file_path in index_by_path
                    else datetime.now().isoformat()
                ),
                "modified_at": past_dt.isoformat(),
                "placement_mode": placement_mode,
                "interaction_count": (
                    registry[index_by_path[file_path]].get("interaction_count", 0)
                    if file_path in index_by_path
                    else 0
                ),
                "last_interaction_at": (
                    registry[index_by_path[file_path]].get("last_interaction_at")
                    if file_path in index_by_path
                    else None
                ),
                "last_process": (
                    registry[index_by_path[file_path]].get("last_process")
                    if file_path in index_by_path
                    else None
                ),
                "verified": True,
            }

            if file_path in index_by_path:
                registry[index_by_path[file_path]] = entry
            else:
                index_by_path[file_path] = len(registry)
                registry.append(entry)

            created_or_updated += 1

    with open(registry_path, "w", encoding="utf-8") as f:
        json.dump(registry, f, indent=2, ensure_ascii=False)

    print(
        f"Done! Processed {created_or_updated} decoys. "
        f"Registry saved to: {registry_path} (Total unique records: {len(registry)})"
    )
    return registry


if __name__ == "__main__":
    test_decoys_dir = r"C:\PurpleShield\test_area\decoys_demo"
    registry_file = r"C:\PurpleShield\logs\honeypots.json"
    generate_honeypots(test_decoys_dir, registry_file, count_per_type=1, placement_mode="static")