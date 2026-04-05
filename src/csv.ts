import fs from "node:fs";

export type CsvRow = Record<string, string>;

export function readCsvFile(filePath: string): CsvRow[] {
  const content = fs.readFileSync(filePath, "utf8");
  return parseCsv(content);
}

export function parseCsv(content: string): CsvRow[] {
  const rows = parseCsvMatrix(content);
  if (rows.length === 0) {
    return [];
  }

  const headers = rows[0]!.map((value) => normalizeCsvCell(value));
  return rows.slice(1).map((cells) => {
    const row: CsvRow = {};
    for (let index = 0; index < headers.length; index += 1) {
      row[headers[index]!] = normalizeCsvCell(cells[index] ?? "");
    }
    return row;
  });
}

function parseCsvMatrix(content: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let inQuotes = false;

  for (let index = 0; index < content.length; index += 1) {
    const char = content[index]!;

    if (inQuotes) {
      if (char === '"') {
        const next = content[index + 1];
        if (next === '"') {
          field += '"';
          index += 1;
        } else {
          inQuotes = false;
        }
      } else {
        field += char;
      }
      continue;
    }

    if (char === '"') {
      inQuotes = true;
      continue;
    }

    if (char === ",") {
      row.push(field);
      field = "";
      continue;
    }

    if (char === "\n") {
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
      continue;
    }

    if (char === "\r") {
      continue;
    }

    field += char;
  }

  if (field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push(row);
  }

  return rows.filter((cells) => cells.some((cell) => cell.length > 0));
}

function normalizeCsvCell(value: string): string {
  return value.replace(/\r/g, "").trim();
}
