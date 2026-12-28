"""Minimal dependency-free Markdown-to-PDF renderer for approved reports."""

from __future__ import annotations

import textwrap

PAGE_WIDTH = 612
PAGE_HEIGHT = 792
MARGIN = 50
LINE_HEIGHT = 14
TOP_Y = 742
MAX_LINES_PER_PAGE = int((TOP_Y - MARGIN) / LINE_HEIGHT) + 1


def _escape_pdf_text(text: str) -> str:
    ascii_text = text.encode("latin-1", errors="replace").decode("latin-1")
    return ascii_text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _prepare_lines(markdown: str) -> list[tuple[str, str, int]]:
    prepared: list[tuple[str, str, int]] = []
    for raw_line in markdown.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            prepared.append(("F1", "", 9))
            continue
        if stripped.startswith("|"):
            separator = stripped.replace("|", "").replace(":", "").replace("-", "")
            if not separator.strip():
                continue
            text = " | ".join(
                cell.strip() for cell in stripped.strip("|").split("|")
            )
            font, size = "F1", 8
        elif stripped.startswith("# "):
            text = stripped[2:].strip()
            font, size = "F2", 14
        elif stripped.startswith("## "):
            text = stripped[3:].strip()
            font, size = "F2", 11
        elif stripped.startswith("### "):
            text = stripped[4:].strip()
            font, size = "F2", 10
        elif stripped.startswith("> "):
            text = stripped[2:].strip()
            font, size = "F1", 9
        elif stripped.startswith("- "):
            text = f"- {stripped[2:].strip()}"
            font, size = "F1", 9
        else:
            text = stripped.replace("**", "").replace("`", "")
            font, size = "F1", 9
        width = max(35, int(92 * 9 / size))
        wrapped = textwrap.wrap(text, width=width) or [""]
        for part in wrapped:
            prepared.append((font, part, size))
    return prepared or [("F1", "", 9)]


def markdown_to_pdf(markdown: str) -> bytes:
    lines = _prepare_lines(markdown)
    pages = [
        lines[index : index + MAX_LINES_PER_PAGE]
        for index in range(0, len(lines), MAX_LINES_PER_PAGE)
    ] or [[]]

    objects: list[bytes] = []

    def add_object(data: bytes) -> int:
        objects.append(data)
        return len(objects)

    font_regular = add_object(
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"
    )
    font_bold = add_object(
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>"
    )
    pages_object_number = len(objects) + 1
    objects.append(b"")
    page_object_numbers: list[int] = []

    for page_lines in pages:
        commands = ["BT"]
        y = TOP_Y
        for font, text, size in page_lines:
            if text:
                commands.append(f"/{font} {size} Tf")
                commands.append(f"1 0 0 1 {MARGIN} {y} Tm")
                commands.append(f"({_escape_pdf_text(text)}) Tj")
            y -= LINE_HEIGHT
        commands.append("ET")
        stream = "\n".join(commands).encode("latin-1", errors="replace")
        content_number = add_object(
            b"<< /Length "
            + str(len(stream)).encode()
            + b" >>\nstream\n"
            + stream
            + b"\nendstream"
        )
        page_object_numbers.append(
            add_object(
                (
                    f"<< /Type /Page /Parent {pages_object_number} 0 R "
                    f"/MediaBox [0 0 {PAGE_WIDTH} {PAGE_HEIGHT}] "
                    f"/Resources << /Font << /F1 {font_regular} 0 R "
                    f"/F2 {font_bold} 0 R >> >> "
                    f"/Contents {content_number} 0 R >>"
                ).encode()
            )
        )

    kids = " ".join(f"{number} 0 R" for number in page_object_numbers)
    objects[pages_object_number - 1] = (
        f"<< /Type /Pages /Kids [{kids}] /Count {len(page_object_numbers)} >>"
    ).encode()
    catalog_number = add_object(
        f"<< /Type /Catalog /Pages {pages_object_number} 0 R >>".encode()
    )

    output = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = [0]
    for number, obj in enumerate(objects, start=1):
        offsets.append(len(output))
        output.extend(f"{number} 0 obj\n".encode())
        output.extend(obj)
        output.extend(b"\nendobj\n")
    xref_offset = len(output)
    output.extend(f"xref\n0 {len(objects) + 1}\n".encode())
    output.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        output.extend(f"{offset:010d} 00000 n \n".encode())
    output.extend(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root {catalog_number} 0 R >>\n"
            f"startxref\n{xref_offset}\n%%EOF\n"
        ).encode()
    )
    return bytes(output)
