/** Tolerant CSV/TSV parsing for SE16N / SUIM / ALV exports. */
export function parseDelimited(text: string): Record<string, string>[] {
  const clean = text.replace(/^\uFEFF/, "");
  const lines = splitLines(clean).filter((l) => l.trim().length > 0);
  if (lines.length === 0) return [];
  const delim = detectDelimiter(lines[0]);
  const header = splitRow(lines[0], delim).map((h) => h.trim());
  const rows: Record<string, string>[] = [];
  for (let i = 1; i < lines.length; i++) {
    const cells = splitRow(lines[i], delim);
    if (cells.every((c) => c.trim() === "")) continue;
    // SE16N sometimes emits a technical-name row under the header; skip pure separators
    if (cells.every((c) => /^[-=_\s]*$/.test(c))) continue;
    const row: Record<string, string> = {};
    header.forEach((h, idx) => { row[h] = (cells[idx] ?? "").trim(); });
    rows.push(row);
  }
  return rows;
}
function splitLines(text: string): string[] {
  const out: string[] = []; let cur = ""; let inQ = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '"') { if (inQ && text[i + 1] === '"') { cur += '""'; i++; } else { inQ = !inQ; cur += c; } }
    else if ((c === "\n" || c === "\r") && !inQ) { if (c === "\r" && text[i + 1] === "\n") i++; out.push(cur); cur = ""; }
    else cur += c;
  }
  if (cur.length) out.push(cur);
  return out;
}
function detectDelimiter(header: string): string {
  const counts: [string, number][] = ["\t", ";", "|", ","].map((d) => [d, header.split(d).length - 1]);
  counts.sort((a, b) => b[1] - a[1]);
  return counts[0][1] > 0 ? counts[0][0] : ",";
}
export function splitRow(line: string, delim: string): string[] {
  const cells: string[] = []; let cur = ""; let inQ = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (inQ) {
      if (c === '"') { if (line[i + 1] === '"') { cur += '"'; i++; } else inQ = false; }
      else cur += c;
    } else if (c === '"' && cur.trim() === "") { inQ = true; cur = ""; }
    else if (c === delim) { cells.push(cur); cur = ""; }
    else cur += c;
  }
  cells.push(cur);
  return cells;
}
/** Normalise a header: "AGR_NAME", "Role Name", "agr-name" -> comparable key. */
export function normKey(k: string): string { return k.toUpperCase().replace(/[^A-Z0-9]/g, ""); }
export function pick(row: Record<string, string>, aliases: string[]): string {
  const map = new Map<string, string>();
  for (const [k, v] of Object.entries(row)) map.set(normKey(k), v);
  for (const a of aliases) { const v = map.get(normKey(a)); if (v !== undefined && v !== "") return v.trim(); }
  return "";
}
/** SAP dates: YYYYMMDD, DD.MM.YYYY, DD/MM/YYYY, YYYY-MM-DD, 00000000 -> ISO or null. */
export function sapDate(raw: string): string | null {
  const s = (raw ?? "").trim();
  if (!s || /^0+$/.test(s.replace(/[.\/-]/g, ""))) return null;
  let m = s.match(/^(\d{4})(\d{2})(\d{2})/); if (m) return iso(m[1], m[2], m[3]);
  m = s.match(/^(\d{4})-(\d{2})-(\d{2})/); if (m) return iso(m[1], m[2], m[3]);
  m = s.match(/^(\d{1,2})[.\/](\d{1,2})[.\/](\d{4})/); if (m) return iso(m[3], m[2].padStart(2, "0"), m[1].padStart(2, "0"));
  m = s.match(/^(\d{1,2})[.\/](\d{1,2})[.\/](\d{2})$/); if (m) return iso("20" + m[3], m[2].padStart(2, "0"), m[1].padStart(2, "0"));
  return null;
}
function iso(y: string, mo: string, d: string): string | null {
  const mm = Number(mo), dd = Number(d);
  if (mm < 1 || mm > 12 || dd < 1 || dd > 31) return null;
  return `${y}-${mo}-${d}`;
}
export function truthyFlag(s: string): boolean { return /^(x|y|yes|true|1)$/i.test((s ?? "").trim()); }
