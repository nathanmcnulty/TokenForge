#!/usr/bin/env python3
"""Draft a v1 inventory snapshot from explicit selections in a pinned index export."""

from bisect import bisect_right
import json
import os
import re
import sys


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

from tokenforge_lib import evidence_archive as archive
from tokenforge_lib import evidence_inventory as inventory


WHOLE_SHA256 = re.compile(r"(?<!\w)[0-9a-fA-F]{64}(?!\w)")
HEADING = re.compile(r"^ {0,3}#{1,6}(?=$|[ \t])(.*)$")
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
LIST_PREFIX = re.compile(r"^ *(?:(?:[-+*]|[0-9]{1,9}[.)]) +)+")
CODE_SPAN = re.compile(r"`([^`]+)`")
ABSOLUTE_LOCATOR = re.compile(r"(?<![^\s|(<])(/[^\s|)`>]+)(?=$|[\s|)>])")


def section_context(lines):
    headings = {}
    fenced_lines = set()
    opener = ""
    content_indent = 0
    for number, line in enumerate(lines, 1):
        expanded = line.expandtabs(4)
        if opener:
            fenced_lines.add(number)
            if expanded[:content_indent].count(" ") == content_indent:
                fence = FENCE.match(expanded[content_indent:])
                if fence and fence[1].startswith(opener) and not fence[2].strip(" "):
                    opener = ""
            continue

        prefix = LIST_PREFIX.match(expanded)
        content_indent = prefix.end() if prefix else 0
        fence = FENCE.match(expanded[content_indent:])
        if fence and (fence[1][0] == "~" or "`" not in fence[2]):
            opener = fence[1]
            fenced_lines.add(number)
        else:
            heading = HEADING.match(line)
            if heading:
                title = heading[1].rstrip(" \t")
                headings[number] = re.sub(r"[ \t]+#+$", "", title).strip(" \t")
    return headings, fenced_lines


def names_archive(text, name):
    code_spans = CODE_SPAN.findall(text)
    # Keep a delimiter that cannot terminate or start a bare locator.
    unquoted = CODE_SPAN.sub("`", text)
    fields = [field for field in re.split(r"[|\t]", unquoted) if "`" not in field]
    unquoted_locators = ABSOLUTE_LOCATOR.findall(unquoted)
    for field in fields + code_spans + unquoted_locators:
        locator = field.strip()
        parent, slash, basename = locator.removesuffix("/").rpartition("/")
        if not slash and locator == name:
            return True
        if slash and not any(c.isspace() for c in parent):
            if basename == name:
                return True
            if basename in {"INDEX.json", "SHA256SUMS"} and parent.rsplit("/", 1)[-1] == name:
                return True
    return False


def draft_snapshot(args):
    if not inventory.is_sha256(args.index_sha256):
        raise archive.VerificationError("expected index SHA-256 must have 64 hex digits")
    pin = args.index_sha256.lower()
    data = inventory.read_pinned_file(args.index, pin, "index")
    try:
        lines = re.split(r"\r\n|\n|\r", data.decode("utf-8-sig"))
    except UnicodeError:
        raise archive.VerificationError("index must be UTF-8") from None
    if not lines[-1]:
        lines.pop()

    headings, fenced_lines = section_context(lines)
    heading_lines = list(headings)

    rows = []
    for number, selection in enumerate(args.archive, 1):
        if len(selection) not in (2, 3):
            raise archive.VerificationError(f"row {number}: expected NAME INDEX_LINE [MANIFEST_SHA256]")
        name, line_number, *explicit = selection
        try:
            index_line = int(line_number) if re.fullmatch(r"[0-9]+", line_number) else 0
        except ValueError:
            index_line = 0
        if not 1 <= index_line <= len(lines):
            raise archive.VerificationError(f"row {number}: index line must be a 1-based line in the export")

        line = lines[index_line - 1]
        digests = {match[0].lower() for match in WHOLE_SHA256.finditer(line)}
        if explicit:
            if not inventory.is_sha256(explicit[0]) or explicit[0].lower() not in digests:
                raise archive.VerificationError(f"row {number}: explicit manifest SHA-256 must match a digest on the selected line")
            manifest_pin = explicit[0].lower()
        elif len(digests) == 1:
            manifest_pin = digests.pop()
        elif digests:
            raise archive.VerificationError(f"row {number}: ambiguous digest; supply the selected manifest SHA-256")
        else:
            raise archive.VerificationError(f"row {number}: no whole SHA-256 digest on the selected line")

        rows.append({"name": name, "manifestSha256": manifest_pin, "indexLine": index_line})

    snapshot = {
        "format": "TokenForgeEvidenceIndexPinSnapshot",
        "schemaVersion": 1,
        "sourceIndex": args.source_index,
        "sourceIndexChecksum": pin,
        "sourceIndexSha256": pin,
        "archives": rows,
    }
    inventory.snapshot_rows(snapshot)
    for number, row in enumerate(rows, 1):
        index_line = row["indexLine"]
        heading_position = bisect_right(heading_lines, index_line)
        section_start = heading_lines[heading_position - 1] if heading_position else 1
        section_end = (
            heading_lines[heading_position] - 1 if heading_position < len(heading_lines) else len(lines)
        )
        first = max(section_start, index_line - 2)
        last = min(section_end, index_line + 2)
        context = [headings.get(section_start, "")]
        context.extend(
            lines[line - 1] for line in range(first, last + 1)
            if line not in fenced_lines and line not in headings
        )
        if not any(names_archive(line, row["name"]) for line in context):
            raise archive.VerificationError(f"row {number}: archive name must appear in the selected line's nearby section context")
    return snapshot


def main():
    parser = archive.ArgumentParser(
        prog="New-TokenForgeEvidenceInventory.py", description=__doc__, allow_abbrev=False,
    )
    parser.add_argument("--index", required=True, help="local UTF-8 index export")
    parser.add_argument("--index-sha256", required=True, help="independently recorded SHA-256 of the export")
    parser.add_argument("--source-index", default="evidence/index.md", help="stable provenance label")
    parser.add_argument(
        "--archive", action="append", nargs="+", required=True, metavar="VALUE",
        help="NAME INDEX_LINE [MANIFEST_SHA256]; repeat for each selected archive",
    )
    args = parser.parse_args()
    try:
        output = json.dumps(draft_snapshot(args), indent=2) + "\n"
        if len(output) > inventory.SNAPSHOT_LIMIT:
            raise archive.VerificationError("snapshot exceeds the 1 MiB limit")
    except archive.VerificationError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    sys.stdout.buffer.write(output.encode("ascii"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
