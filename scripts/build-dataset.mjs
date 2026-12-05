#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, "..");

const SOURCES = [
  { name: "posts.json", url: "https://data.ransomware.live/posts.json", kind: "json" },
  { name: "victims.json", url: "https://data.ransomware.live/victims.json", kind: "json" },
  { name: "victims.csv", url: "https://data.ransomware.live/victims.csv", kind: "csv" },
];

const USER_AGENT =
  "ransomware-bar-chart-race/1.0 (+https://github.com/BitsOfBinary/ransomware-bar-chart-race)";

const START_MONTH = "2020-01";
const MIN_GROUP_TOTAL = 5;

const DISPLAY_NAME_MAP = new Map([
  ["lockbit3", "LockBit 3.0"],
  ["lockbit2", "LockBit 2.0"],
  ["lockbit", "LockBit"],
  ["alphv", "ALPHV / BlackCat"],
  ["clop", "Cl0p"],
  ["conti", "Conti"],
  ["ransomhub", "RansomHub"],
  ["akira", "Akira"],
  ["qilin", "Qilin"],
  ["play", "Play"],
  ["medusa", "Medusa"],
  ["blackbasta", "Black Basta"],
  ["bianlian", "BianLian"],
  ["8base", "8Base"],
  ["incransom", "INC Ransom"],
  ["hunters", "Hunters International"],
  ["rhysida", "Rhysida"],
  ["royal", "Royal"],
  ["vice_society", "Vice Society"],
  ["vicesociety", "Vice Society"],
  ["revil", "REvil"],
  ["hive", "Hive"],
  ["cactus", "Cactus"],
  ["dragonforce", "DragonForce"],
  ["safepay", "SafePay"],
  ["lynx", "Lynx"],
  ["sinobi", "Sinobi"],
  ["babuk", "Babuk"],
  ["maze", "Maze"],
  ["avaddon", "Avaddon"],
  ["pysa", "PYSA"],
  ["ragnar_locker", "Ragnar Locker"],
  ["cuba", "Cuba"],
  ["karakurt", "Karakurt"],
  ["stormous", "Stormous"],
  ["meow", "Meow"],
  ["fog", "Fog"],
  ["killsec", "KillSec"],
  ["babuk2", "Babuk 2"],
  ["thegentlemen", "The Gentlemen"],
  ["blackbyte", "BlackByte"],
]);

function parseArgs(argv) {
  const opts = {
    refresh: false,
    out: path.join(ROOT_DIR, "site", "data", "ransomware-race.json"),
    cacheDir: path.join(ROOT_DIR, ".cache"),
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--refresh") {
      opts.refresh = true;
    } else if (arg === "--out" && argv[i + 1]) {
      opts.out = path.resolve(process.cwd(), argv[++i]);
    } else if (arg === "--cache-dir" && argv[i + 1]) {
      opts.cacheDir = path.resolve(process.cwd(), argv[++i]);
    }
  }
  return opts;
}

/**
 * RFC-4180 CSV parser supporting quoted fields, escaped quotes (""),
 * and embedded newlines inside quoted values.
 */
function parseCsv(text) {
  const rows = [];
  let row = [];
  let field = "";
  let inQuotes = false;

  // Strip UTF-8 BOM if present
  const startIdx = text.charCodeAt(0) === 0xfeff ? 1 : 0;

  for (let i = startIdx; i < text.length; i++) {
    const ch = text[i];

    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
      continue;
    }

    if (ch === '"') {
      inQuotes = true;
    } else if (ch === ",") {
      row.push(field);
      field = "";
    } else if (ch === "\r") {
      if (text[i + 1] === "\n") {
        i++;
      }
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
    } else if (ch === "\n") {
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
    } else {
      field += ch;
    }
  }

  if (field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push(row);
  }

  if (rows.length === 0) return [];

  const headers = rows[0].map((h) => h.trim());
  const records = [];
  for (let r = 1; r < rows.length; r++) {
    const values = rows[r];
    if (values.length === 1 && values[0] === "") continue;
    const obj = {};
    for (let c = 0; c < headers.length; c++) {
      obj[headers[c]] = values[c] ?? "";
    }
    records.push(obj);
  }
  return records;
}

async function fetchOrLoadSource(cacheDir, refresh) {
  fs.mkdirSync(cacheDir, { recursive: true });

  if (!refresh) {
    for (const src of SOURCES) {
      const cachePath = path.join(cacheDir, src.name);
      if (fs.existsSync(cachePath)) {
        const raw = fs.readFileSync(cachePath, "utf8");
        if (raw.trim().length > 0) {
          console.log(`[cache] Using cached ${src.name} (${(raw.length / 1024 / 1024).toFixed(2)} MB)`);
          return { src, raw, fromCache: true };
        }
      }
    }
  }

  const errors = [];
  for (const src of SOURCES) {
    console.log(`[fetch] Trying ${src.url} ...`);
    try {
      const res = await fetch(src.url, {
        headers: {
          "User-Agent": USER_AGENT,
          Accept: src.kind === "json" ? "application/json" : "text/csv,text/plain,*/*",
        },
      });

      if (res.status === 429) {
        const body = await res.text();
        console.warn(`[fetch] HTTP 429 rate-limited on ${src.name}: ${body.trim()}`);
        errors.push(`${src.name}: HTTP 429`);
        continue;
      }

      if (!res.ok) {
        console.warn(`[fetch] HTTP ${res.status} on ${src.name}`);
        errors.push(`${src.name}: HTTP ${res.status}`);
        continue;
      }

      const raw = await res.text();
      if (!raw || raw.trim().length === 0) {
        console.warn(`[fetch] Empty response from ${src.name}`);
        errors.push(`${src.name}: empty body`);
        continue;
      }

      if (src.kind === "json") {
        let parsed;
        try {
          parsed = JSON.parse(raw);
        } catch (err) {
          console.warn(`[fetch] Invalid JSON from ${src.name}: ${err.message}`);
          errors.push(`${src.name}: invalid JSON`);
          continue;
        }
        if (!Array.isArray(parsed)) {
          console.warn(`[fetch] Expected JSON array from ${src.name}, got ${typeof parsed}`);
          errors.push(`${src.name}: non-array JSON`);
          continue;
        }
      }

      const cachePath = path.join(cacheDir, src.name);
      fs.writeFileSync(cachePath, raw, "utf8");
      console.log(`[fetch] Downloaded ${src.name} (${(raw.length / 1024 / 1024).toFixed(2)} MB) -> cached`);
      return { src, raw, fromCache: false };
    } catch (err) {
      console.warn(`[fetch] Request error on ${src.name}: ${err.message}`);
      errors.push(`${src.name}: ${err.message}`);
    }
  }

  throw new Error(`All Ransomware.live sources failed: ${errors.join("; ")}`);
}

function formatDisplayName(groupId, mostFrequentOriginal) {
  if (DISPLAY_NAME_MAP.has(groupId)) {
    return DISPLAY_NAME_MAP.get(groupId);
  }
  const orig = (mostFrequentOriginal || groupId).trim();
  // Preserve casing if the original already mixes uppercase/lowercase meaningfully
  if (/[A-Z]/.test(orig) && /[a-z]/.test(orig)) {
    return orig.replace(/[_]+/g, " ");
  }
  if (/^[A-Z0-9_-]+$/.test(orig) && orig.length <= 6) {
    return orig.replace(/[_]+/g, " ");
  }
  return orig
    .replace(/[_-]+/g, " ")
    .split(/\s+/)
    .filter(Boolean)
    .map((word) => {
      if (/^[A-Z0-9]+$/.test(word) && word.length <= 4) return word;
      return word.charAt(0).toUpperCase() + word.slice(1).toLowerCase();
    })
    .join(" ");
}

function getFieldCaseInsensitive(record, candidates) {
  for (const key of candidates) {
    if (record[key] !== undefined && record[key] !== null && String(record[key]).trim() !== "") {
      return String(record[key]).trim();
    }
  }
  const lowerMap = new Map();
  for (const [k, v] of Object.entries(record)) {
    lowerMap.set(k.toLowerCase(), v);
  }
  for (const key of candidates) {
    const v = lowerMap.get(key.toLowerCase());
    if (v !== undefined && v !== null && String(v).trim() !== "") {
      return String(v).trim();
    }
  }
  return "";
}

function extractYearMonth(dateStr) {
  const m = /^(\d{4})-(\d{2})/.exec(dateStr);
  if (!m) return null;
  const year = Number(m[1]);
  const month = Number(m[2]);
  if (year < 2015 || month < 1 || month > 12) return null;
  return `${m[1]}-${m[2]}`;
}

function buildMonthRange(startMonth, endMonth) {
  const [sy, sm] = startMonth.split("-").map(Number);
  const [ey, em] = endMonth.split("-").map(Number);
  const months = [];
  let y = sy;
  let m = sm;
  while (y < ey || (y === ey && m <= em)) {
    months.push(`${String(y).padStart(4, "0")}-${String(m).padStart(2, "0")}`);
    m++;
    if (m > 12) {
      m = 1;
      y++;
    }
  }
  return months;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const { src, raw } = await fetchOrLoadSource(opts.cacheDir, opts.refresh);

  const records = src.kind === "json" ? JSON.parse(raw) : parseCsv(raw);
  if (!Array.isArray(records) || records.length === 0) {
    throw new Error(`Parsed 0 records from ${src.name}`);
  }

  console.log(`[parse] Parsed ${records.length.toLocaleString()} raw records from ${src.name}`);
  console.log(`[parse] Detected fields: ${Object.keys(records[0]).join(", ")}`);

  const now = new Date();
  const currentUtcMonth = `${now.getUTCFullYear()}-${String(now.getUTCMonth() + 1).padStart(2, "0")}`;

  const seenKeys = new Set();
  const groupCasingCounts = new Map(); // groupId -> Map<orig, count>
  const groupMonthCounts = new Map();  // groupId -> Map<YYYY-MM, count>
  const groupTotalsAll = new Map();    // groupId -> total count (>= START_MONTH)
  const monthTotalsMap = new Map();    // YYYY-MM -> total count across all groups

  let pre2020Records = 0;
  let invalidDateRecords = 0;
  let futureDateRecords = 0;
  let missingGroupRecords = 0;
  let duplicateRecords = 0;
  let validRecords = 0;
  let maxMonth = START_MONTH;

  for (const rec of records) {
    const rawGroup = getFieldCaseInsensitive(rec, ["group_name", "group", "gang"]);
    if (!rawGroup) {
      missingGroupRecords++;
      continue;
    }
    const groupId = rawGroup.toLowerCase();

    const rawDate = getFieldCaseInsensitive(rec, [
      "discovered",
      "published",
      "attackdate",
      "date",
    ]);
    const ym = extractYearMonth(rawDate);
    if (!ym) {
      invalidDateRecords++;
      continue;
    }
    if (ym > currentUtcMonth) {
      futureDateRecords++;
      continue;
    }
    if (ym < START_MONTH) {
      pre2020Records++;
      continue;
    }

    const rawTitle = getFieldCaseInsensitive(rec, ["post_title", "victim", "title", "name"]);
    if (rawTitle) {
      const dedupKey = `${groupId}\0${rawTitle.toLowerCase()}\0${ym}`;
      if (seenKeys.has(dedupKey)) {
        duplicateRecords++;
        continue;
      }
      seenKeys.add(dedupKey);
    }

    validRecords++;
    if (ym > maxMonth) maxMonth = ym;

    // Track original casing frequency
    let casingMap = groupCasingCounts.get(groupId);
    if (!casingMap) {
      casingMap = new Map();
      groupCasingCounts.set(groupId, casingMap);
    }
    casingMap.set(rawGroup, (casingMap.get(rawGroup) || 0) + 1);

    // Track monthly counts per group
    let mMap = groupMonthCounts.get(groupId);
    if (!mMap) {
      mMap = new Map();
      groupMonthCounts.set(groupId, mMap);
    }
    mMap.set(ym, (mMap.get(ym) || 0) + 1);

    groupTotalsAll.set(groupId, (groupTotalsAll.get(groupId) || 0) + 1);
    monthTotalsMap.set(ym, (monthTotalsMap.get(ym) || 0) + 1);
  }

  const months = buildMonthRange(START_MONTH, maxMonth);
  const monthlyTotals = months.map((m) => monthTotalsMap.get(m) || 0);

  const groups = [];
  const monthly = {};

  const sortedGroupIds = [...groupTotalsAll.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));

  for (const [groupId, total] of sortedGroupIds) {
    if (total < MIN_GROUP_TOTAL) continue;

    const casingMap = groupCasingCounts.get(groupId);
    let bestOriginal = groupId;
    let bestCount = -1;
    for (const [orig, count] of casingMap.entries()) {
      if (count > bestCount) {
        bestCount = count;
        bestOriginal = orig;
      }
    }

    const name = formatDisplayName(groupId, bestOriginal);
    groups.push({ id: groupId, name, total });

    const mMap = groupMonthCounts.get(groupId);
    monthly[groupId] = months.map((m) => mMap.get(m) || 0);
  }

  const payload = {
    generatedAt: new Date().toISOString(),
    source: "Ransomware.live",
    sourceUrl: "https://www.ransomware.live/",
    sourceFile: src.name,
    totalRecords: validRecords,
    pre2020Records,
    totalGroups: groupTotalsAll.size,
    includedGroups: groups.length,
    startMonth: START_MONTH,
    endMonth: maxMonth,
    months,
    monthlyTotals,
    groups,
    monthly,
  };

  fs.mkdirSync(path.dirname(opts.out), { recursive: true });
  // Compact JSON keeps file size small while keeping top-level structure readable
  const lines = [
    "{",
    `  "generatedAt": ${JSON.stringify(payload.generatedAt)},`,
    `  "source": ${JSON.stringify(payload.source)},`,
    `  "sourceUrl": ${JSON.stringify(payload.sourceUrl)},`,
    `  "sourceFile": ${JSON.stringify(payload.sourceFile)},`,
    `  "totalRecords": ${payload.totalRecords},`,
    `  "pre2020Records": ${payload.pre2020Records},`,
    `  "totalGroups": ${payload.totalGroups},`,
    `  "includedGroups": ${payload.includedGroups},`,
    `  "startMonth": ${JSON.stringify(payload.startMonth)},`,
    `  "endMonth": ${JSON.stringify(payload.endMonth)},`,
    `  "months": ${JSON.stringify(payload.months)},`,
    `  "monthlyTotals": ${JSON.stringify(payload.monthlyTotals)},`,
    `  "groups": [`,
    ...payload.groups.map(
      (g, idx) => `    ${JSON.stringify(g)}${idx < payload.groups.length - 1 ? "," : ""}`
    ),
    `  ],`,
    `  "monthly": {`,
    ...Object.entries(payload.monthly).map(
      ([id, arr], idx, entries) =>
        `    ${JSON.stringify(id)}: ${JSON.stringify(arr)}${idx < entries.length - 1 ? "," : ""}`
    ),
    `  }`,
    "}",
    "",
  ];
  fs.writeFileSync(opts.out, lines.join("\n"), "utf8");

  const stats = fs.statSync(opts.out);
  console.log(
    `[build] Wrote ${opts.out} (${(stats.size / 1024).toFixed(1)} KB)`
  );
  console.log(
    `[stats] Valid records (${START_MONTH}..${maxMonth}): ${validRecords.toLocaleString()} | ` +
      `Pre-2020: ${pre2020Records} | Invalid date: ${invalidDateRecords} | ` +
      `Future date: ${futureDateRecords} | Missing group: ${missingGroupRecords} | Deduped: ${duplicateRecords}`
  );
  console.log(
    `[stats] Groups: ${groups.length} included (>= ${MIN_GROUP_TOTAL} posts) out of ${groupTotalsAll.size} total`
  );
  console.log("[top15] Overall leaders:");
  for (const g of groups.slice(0, 15)) {
    console.log(`  - ${g.name} (${g.id}): ${g.total.toLocaleString()}`);
  }
}

main().catch((err) => {
  console.error("[error]", err.message);
  process.exit(1);
});
