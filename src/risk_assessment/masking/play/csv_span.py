"""CSV parsing with source spans and minimal-rewrite formatting."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(slots=True)
class CsvCell:
    """One CSV field."""

    row: int
    column: int
    start: int
    end: int
    raw: str
    value: str


@dataclass(slots=True)
class CsvTable:
    """Parsed CSV document."""

    rows: list[list[CsvCell]] = field(default_factory=list)
    header: list[str] | None = None

    def column_index(self, column: str | int) -> int:
        """Resolve a column name or index."""
        if isinstance(column, int):
            return column
        if self.header is None:
            raise ValueError(f"Column {column!r} requires a header row")
        try:
            return self.header.index(column)
        except ValueError as err:
            raise ValueError(f"Unknown CSV column {column!r}") from err


class CsvParser:
    """Parse CSV while retaining every field's source span."""

    def __init__(self, text: str, *, delimiter: str = ",", has_header: bool = False) -> None:
        if len(delimiter) != 1:
            raise ValueError("CSV delimiter must be a single character")
        self.text = text
        self.delimiter = delimiter
        self.has_header = has_header

    def parse(self) -> CsvTable:
        """Parse the document."""
        table = CsvTable()
        text = self.text
        length = len(text)
        position = 0
        row_index = 0

        while position <= length:
            row: list[CsvCell] = []
            column_index = 0
            while True:
                start = position
                if position < length and text[position] == '"':
                    position += 1
                    while position < length:
                        if text[position] == '"':
                            if position + 1 < length and text[position + 1] == '"':
                                position += 2
                                continue
                            position += 1
                            break
                        position += 1
                    while position < length and text[position] not in f"{self.delimiter}\r\n":
                        position += 1
                else:
                    while position < length and text[position] not in f"{self.delimiter}\r\n":
                        position += 1
                raw = text[start:position]
                row.append(
                    CsvCell(
                        row=row_index,
                        column=column_index,
                        start=start,
                        end=position,
                        raw=raw,
                        value=_unquote(raw),
                    ),
                )
                column_index += 1
                if position < length and text[position] == self.delimiter:
                    position += 1
                    continue
                break
            table.rows.append(row)
            if position >= length:
                break
            if text[position] == "\r" and position + 1 < length and text[position + 1] == "\n":
                position += 2
            else:
                position += 1
            row_index += 1
            if position == length:
                break

        if self.has_header and table.rows:
            table.header = [cell.value for cell in table.rows[0]]
        return table


def _unquote(raw: str) -> str:
    if len(raw) >= 2 and raw.startswith('"') and raw.endswith('"'):
        return raw[1:-1].replace('""', '"')
    return raw


def format_cell(value: str, original_raw: str, delimiter: str = ",") -> str:
    """Format a replacement field, preserving the original quoting style."""
    must_quote = original_raw.startswith('"') or any(char in value for char in f'{delimiter}"\r\n')
    if must_quote:
        return '"' + value.replace('"', '""') + '"'
    return value
