#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, "..");

export const SOURCES = [
  { name: "posts.json", url: "https://data.ransomware.live/posts.json", kind: "json" },
  { name: "victims.json", url: "https://data.ransomware.live/victims.json", kind: "json" },
  { name: "victims.csv", url: "https://data.ransomware.live/victims.csv", kind: "csv" },
];

const USER_AGENT =
  "ransomware-bar-chart-race/1.0 (+https://github.com/BitsOfBinary/ransomware-bar-chart-race)";

export const START_MONTH = "2020-01";
export const MIN_GROUP_TOTAL = 5;

export const GROUP_FIELD_CANDIDATES = ["group_name", "group", "gang"];
export const DATE_FIELD_CANDIDATES = ["discovered", "published", "attackdate", "date"];
export const TITLE_FIELD_CANDIDATES = ["post_title", "victim", "title", "name"];

export const DEFAULT_THRESHOLDS = {
  // Upstream & parse floors
  minRawRecords: 100,
  minValidRecords: 100,
  minIncludedGroups: 5,
  maxMissingGroupRatio: 0.20,
  maxInvalidDateRatio: 0.20,
  // Baseline diff guardrails
  maxTotalRecordsDropPct: 0.05,
  maxIncludedGroupsDropPct: 0.05,
  recentGraceMonths: 2,
  minHistoricalMonthCountForRegression: 20,
  maxHistoricalMonthDropPct: 0.15,
  minHistoricalMonthAbsDrop: 10,
  maxHistoricalTotalDropPct: 0.03,
  minCountForZeroOutCheck: 5,
  // Anomaly / spike detection (non-blocking warnings)
  historicalMonthSpikeDelta: 100,
  historicalMonthSpikePct: 0.25,
  recentMonthSpikeMultiplier: 3.0,
  recentMonthSpikeMinTotal: 300,
  groupMonthDumpMinDelta: 200,
  groupMonthDumpMultiplier: 3.0,
};

const YEAR_MONTH_RE = /^\d{4}-(0[1-9]|1[0-2])$/;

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

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function parseArgs(argv) {
  const opts = {
    refresh: false,
    force: false,
    out: path.join(ROOT_DIR, "site", "data", "ransomware-race.json"),
    baseline: undefined,
    cacheDir: path.join(ROOT_DIR, ".cache"),
    summaryFile: process.env.GITHUB_STEP_SUMMARY || null,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--refresh") {
      opts.refresh = true;
    } else if (arg === "--force") {
      opts.force = true;
    } else if (arg === "--out" && argv[i + 1]) {
      opts.out = path.resolve(process.cwd(), argv[++i]);
    } else if (arg === "--baseline" && argv[i + 1]) {
      opts.baseline = path.resolve(process.cwd(), argv[++i]);
    } else if (arg === "--cache-dir" && argv[i + 1]) {
      opts.cacheDir = path.resolve(process.cwd(), argv[++i]);
    } else if (arg === "--summary-file" && argv[i + 1]) {
      opts.summaryFile = path.resolve(process.cwd(), argv[++i]);
    }
  }
  return opts;
}

/**
 * RFC-4180 CSV parser supporting quoted fields, escaped quotes (""),
 * and embedded newlines inside quoted values.
 */
export function parseCsv(text) {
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

function validateRawSourceContainer(src, raw) {
  if (!raw || raw.trim().length === 0) {
    return "empty body";
  }

  if (src.kind === "json") {
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      return `invalid JSON (${err.message})`;
    }
    if (!Array.isArray(parsed)) {
      return `non-array JSON (${typeof parsed})`;
    }
    if (parsed.length === 0) {
      return "empty JSON array";
    }
    if (!isPlainObject(parsed[0])) {
      return "JSON array element is not an object";
    }
    return null;
  }

  if (src.kind === "csv") {
    if (/^\s*(?:<!doctype\s+html|<html\b)/i.test(raw)) {
      return "HTML response instead of CSV";
    }
    const nonEmptyLines = raw.split(/\r?\n/).filter((line) => line.trim().length > 0);
    if (nonEmptyLines.length < 2) {
      return "CSV has fewer than 2 non-empty lines";
    }
    return null;
  }

  return null;
}

export async function fetchOrLoadSource(cacheDir, refresh, options = {}) {
  const {
    sources = SOURCES,
    fetchImpl = globalThis.fetch,
    timeoutMs = 30_000,
    logger = console,
  } = options;

  fs.mkdirSync(cacheDir, { recursive: true });

  if (!refresh) {
    for (const src of sources) {
      const cachePath = path.join(cacheDir, src.name);
      if (fs.existsSync(cachePath)) {
        const raw = fs.readFileSync(cachePath, "utf8");
        if (raw.trim().length > 0) {
          logger.log(
            `[cache] Using cached ${src.name} (${(raw.length / 1024 / 1024).toFixed(2)} MB)`
          );
          return { src, raw, fromCache: true };
        }
      }
    }
  }

  const errors = [];
  for (const src of sources) {
    logger.log(`[fetch] Trying ${src.url} ...`);
    try {
      const signal =
        timeoutMs > 0 && typeof AbortSignal !== "undefined" && AbortSignal.timeout
          ? AbortSignal.timeout(timeoutMs)
          : undefined;
      const res = await fetchImpl(src.url, {
        headers: {
          "User-Agent": USER_AGENT,
          Accept: src.kind === "json" ? "application/json" : "text/csv,text/plain,*/*",
        },
        signal,
      });

      if (res.status === 429) {
        const body = await res.text();
        logger.warn(`[fetch] HTTP 429 rate-limited on ${src.name}: ${body.trim()}`);
        errors.push(`${src.name}: HTTP 429`);
        continue;
      }

      if (!res.ok) {
        logger.warn(`[fetch] HTTP ${res.status} on ${src.name}`);
        errors.push(`${src.name}: HTTP ${res.status}`);
        continue;
      }

      const raw = await res.text();
      const containerErr = validateRawSourceContainer(src, raw);
      if (containerErr) {
        logger.warn(`[fetch] Rejected ${src.name}: ${containerErr}`);
        errors.push(`${src.name}: ${containerErr}`);
        continue;
      }

      const cachePath = path.join(cacheDir, src.name);
      fs.writeFileSync(cachePath, raw, "utf8");
      logger.log(
        `[fetch] Downloaded ${src.name} (${(raw.length / 1024 / 1024).toFixed(2)} MB) -> cached`
      );
      return { src, raw, fromCache: false };
    } catch (err) {
      logger.warn(`[fetch] Request error on ${src.name}: ${err.message}`);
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

export function buildDatasetFromRecords(records, options = {}) {
  const {
    sourceName = "posts.json",
    now = new Date(),
    startMonth = START_MONTH,
    minGroupTotal = MIN_GROUP_TOTAL,
  } = options;

  if (!Array.isArray(records)) {
    throw new Error(`Expected array of records from ${sourceName}`);
  }

  const detectedFieldSet = new Set();
  let sampleObjects = 0;
  for (const rec of records) {
    if (!isPlainObject(rec)) continue;
    for (const key of Object.keys(rec)) {
      detectedFieldSet.add(key);
    }
    sampleObjects++;
    if (sampleObjects >= 50) break;
  }

  const detectedFields = [...detectedFieldSet];
  const detectedLower = new Set(detectedFields.map((f) => f.toLowerCase()));
  const hasGroupField = GROUP_FIELD_CANDIDATES.some((f) => detectedLower.has(f));
  const hasDateField = DATE_FIELD_CANDIDATES.some((f) => detectedLower.has(f));

  const currentUtcMonth = `${now.getUTCFullYear()}-${String(now.getUTCMonth() + 1).padStart(2, "0")}`;

  const seenKeys = new Set();
  const groupCasingCounts = new Map(); // groupId -> Map<orig, count>
  const groupMonthCounts = new Map(); // groupId -> Map<YYYY-MM, count>
  const groupTotalsAll = new Map(); // groupId -> total count (>= startMonth)
  const monthTotalsMap = new Map(); // YYYY-MM -> total count across all groups

  let pre2020Records = 0;
  let invalidDateRecords = 0;
  let futureDateRecords = 0;
  let missingGroupRecords = 0;
  let duplicateRecords = 0;
  let nonObjectRecords = 0;
  let validRecords = 0;
  let maxMonth = startMonth;

  for (const rec of records) {
    if (!isPlainObject(rec)) {
      nonObjectRecords++;
      continue;
    }

    const rawGroup = getFieldCaseInsensitive(rec, GROUP_FIELD_CANDIDATES);
    if (!rawGroup) {
      missingGroupRecords++;
      continue;
    }
    const groupId = rawGroup.toLowerCase();

    const rawDate = getFieldCaseInsensitive(rec, DATE_FIELD_CANDIDATES);
    const ym = extractYearMonth(rawDate);
    if (!ym) {
      invalidDateRecords++;
      continue;
    }
    if (ym > currentUtcMonth) {
      futureDateRecords++;
      continue;
    }
    if (ym < startMonth) {
      pre2020Records++;
      continue;
    }

    const rawTitle = getFieldCaseInsensitive(rec, TITLE_FIELD_CANDIDATES);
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

  const months = buildMonthRange(startMonth, maxMonth);
  const monthlyTotals = months.map((m) => monthTotalsMap.get(m) || 0);

  const groups = [];
  const monthly = {};

  const sortedGroupIds = [...groupTotalsAll.entries()].sort(
    (a, b) => b[1] - a[1] || a[0].localeCompare(b[0])
  );

  for (const [groupId, total] of sortedGroupIds) {
    if (total < minGroupTotal) continue;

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
    generatedAt: now.toISOString(),
    source: "Ransomware.live",
    sourceUrl: "https://www.ransomware.live/",
    sourceFile: sourceName,
    totalRecords: validRecords,
    pre2020Records,
    totalGroups: groupTotalsAll.size,
    includedGroups: groups.length,
    startMonth,
    endMonth: maxMonth,
    months,
    monthlyTotals,
    groups,
    monthly,
  };

  const stats = {
    rawRecords: records.length,
    validRecords,
    pre2020Records,
    invalidDateRecords,
    futureDateRecords,
    missingGroupRecords,
    duplicateRecords,
    nonObjectRecords,
    detectedFields,
    hasGroupField,
    hasDateField,
  };

  return { payload, stats };
}

export function validatePayloadSchema(payload) {
  const errors = [];
  if (!isPlainObject(payload)) {
    return ["Payload root must be a plain object"];
  }

  for (const field of ["generatedAt", "source", "sourceUrl", "sourceFile", "startMonth", "endMonth"]) {
    if (typeof payload[field] !== "string" || payload[field].trim() === "") {
      errors.push(`Missing or invalid string field "${field}"`);
    }
  }

  for (const field of ["totalRecords", "pre2020Records", "totalGroups", "includedGroups"]) {
    if (!Number.isInteger(payload[field]) || payload[field] < 0) {
      errors.push(`Field "${field}" must be a non-negative integer`);
    }
  }

  const validStart = typeof payload.startMonth === "string" && YEAR_MONTH_RE.test(payload.startMonth);
  const validEnd = typeof payload.endMonth === "string" && YEAR_MONTH_RE.test(payload.endMonth);
  if (!validStart) {
    errors.push(`Invalid startMonth "${payload.startMonth}" (expected YYYY-MM)`);
  }
  if (!validEnd) {
    errors.push(`Invalid endMonth "${payload.endMonth}" (expected YYYY-MM)`);
  }
  if (validStart && validEnd && payload.startMonth > payload.endMonth) {
    errors.push(`startMonth (${payload.startMonth}) is after endMonth (${payload.endMonth})`);
  }

  if (!Array.isArray(payload.months) || payload.months.length === 0) {
    errors.push(`Field "months" must be a non-empty array`);
  } else if (validStart && validEnd && payload.startMonth <= payload.endMonth) {
    const expectedMonths = buildMonthRange(payload.startMonth, payload.endMonth);
    if (
      payload.months.length !== expectedMonths.length ||
      payload.months.some((m, idx) => m !== expectedMonths[idx])
    ) {
      errors.push(
        `Field "months" must be consecutive YYYY-MM strings from ${payload.startMonth} to ${payload.endMonth}`
      );
    }
  }

  const monthsLen = Array.isArray(payload.months) ? payload.months.length : 0;

  if (!Array.isArray(payload.monthlyTotals)) {
    errors.push(`Field "monthlyTotals" must be an array`);
  } else {
    if (monthsLen > 0 && payload.monthlyTotals.length !== monthsLen) {
      errors.push(
        `monthlyTotals length (${payload.monthlyTotals.length}) does not match months length (${monthsLen})`
      );
    }
    let sumMonthlyTotals = 0;
    let badEntry = false;
    for (const v of payload.monthlyTotals) {
      if (!Number.isInteger(v) || v < 0) {
        badEntry = true;
        break;
      }
      sumMonthlyTotals += v;
    }
    if (badEntry) {
      errors.push(`monthlyTotals must contain only non-negative integers`);
    } else if (Number.isInteger(payload.totalRecords) && sumMonthlyTotals !== payload.totalRecords) {
      errors.push(
        `Sum of monthlyTotals (${sumMonthlyTotals}) does not equal totalRecords (${payload.totalRecords})`
      );
    }
  }

  const groupIds = [];
  const seenGroupIds = new Set();
  if (!Array.isArray(payload.groups)) {
    errors.push(`Field "groups" must be an array`);
  } else {
    if (Number.isInteger(payload.includedGroups) && payload.groups.length !== payload.includedGroups) {
      errors.push(
        `groups length (${payload.groups.length}) does not match includedGroups (${payload.includedGroups})`
      );
    }
    for (let i = 0; i < payload.groups.length; i++) {
      const g = payload.groups[i];
      if (!isPlainObject(g)) {
        errors.push(`groups[${i}] must be an object`);
        continue;
      }
      if (typeof g.id !== "string" || g.id.trim() === "") {
        errors.push(`groups[${i}].id must be a non-empty string`);
      } else {
        if (seenGroupIds.has(g.id)) {
          errors.push(`Duplicate group id "${g.id}" in groups`);
        }
        seenGroupIds.add(g.id);
        groupIds.push(g.id);
      }
      if (typeof g.name !== "string" || g.name.trim() === "") {
        errors.push(`groups[${i}].name must be a non-empty string`);
      }
      if (!Number.isInteger(g.total) || g.total < 0) {
        errors.push(`groups[${i}].total must be a non-negative integer`);
      }
    }
  }

  if (!isPlainObject(payload.monthly)) {
    errors.push(`Field "monthly" must be a plain object`);
  } else if (Array.isArray(payload.groups)) {
    const monthlyKeys = Object.keys(payload.monthly);
    const monthlyKeySet = new Set(monthlyKeys);
    if (monthlyKeys.length !== seenGroupIds.size || groupIds.some((id) => !monthlyKeySet.has(id))) {
      errors.push(`Keys of "monthly" must match "groups" IDs exactly`);
    }
    for (const g of payload.groups) {
      if (!isPlainObject(g) || typeof g.id !== "string") continue;
      const arr = payload.monthly[g.id];
      if (!Array.isArray(arr)) {
        errors.push(`monthly["${g.id}"] must be an array`);
        continue;
      }
      if (monthsLen > 0 && arr.length !== monthsLen) {
        errors.push(`monthly["${g.id}"] length (${arr.length}) does not match months length (${monthsLen})`);
        continue;
      }
      let sum = 0;
      let bad = false;
      for (const v of arr) {
        if (!Number.isInteger(v) || v < 0) {
          bad = true;
          break;
        }
        sum += v;
      }
      if (bad) {
        errors.push(`monthly["${g.id}"] must contain only non-negative integers`);
      } else if (Number.isInteger(g.total) && sum !== g.total) {
        errors.push(`Sum of monthly["${g.id}"] (${sum}) does not equal groups total (${g.total})`);
      }
    }
  }

  return errors;
}

function makeMetricDelta(prev, next) {
  if (prev === null || prev === undefined) {
    return { prev: null, next, delta: null, pct: null };
  }
  const delta = next - prev;
  const pct = prev > 0 ? delta / prev : null;
  return { prev, next, delta, pct };
}

export function computeDatasetDiff(next, prev, options = {}) {
  const recentGraceMonths = options.recentGraceMonths ?? DEFAULT_THRESHOLDS.recentGraceMonths;

  if (!prev) {
    return {
      hasBaseline: false,
      totalRecords: makeMetricDelta(null, next.totalRecords),
      includedGroups: makeMetricDelta(null, next.includedGroups),
      totalGroups: makeMetricDelta(null, next.totalGroups),
      endMonth: { prev: null, next: next.endMonth },
      monthsAdded: [...next.months],
      monthsRemoved: [],
      monthChanges: [],
      historicalTotals: null,
      newGroups: next.groups.map((g) => ({ id: g.id, name: g.name, total: g.total })),
      removedGroups: [],
      topMovers: [],
      largestDrops: [],
    };
  }

  const prevMonthIdx = new Map(prev.months.map((m, idx) => [m, idx]));
  const nextMonthIdx = new Map(next.months.map((m, idx) => [m, idx]));
  const allMonths = [...new Set([...prev.months, ...next.months])].sort();

  const historicalCutoffIdx = prev.months.length - recentGraceMonths;
  const monthsAdded = next.months.filter((m) => !prevMonthIdx.has(m));
  const monthsRemoved = prev.months.filter((m) => !nextMonthIdx.has(m));

  const monthChanges = [];
  let histPrevSum = 0;
  let histNextSum = 0;

  for (const month of allMonths) {
    const pIdx = prevMonthIdx.get(month) ?? -1;
    const nIdx = nextMonthIdx.get(month) ?? -1;
    const prevTotal = pIdx >= 0 ? (prev.monthlyTotals[pIdx] ?? 0) : 0;
    const nextTotal = nIdx >= 0 ? (next.monthlyTotals[nIdx] ?? 0) : 0;
    const delta = nextTotal - prevTotal;
    const pct = prevTotal > 0 ? delta / prevTotal : null;
    const isHistorical = pIdx >= 0 && pIdx < historicalCutoffIdx;
    const isNew = pIdx === -1 && nIdx >= 0;
    const isMissing = pIdx >= 0 && nIdx === -1;

    if (isHistorical) {
      histPrevSum += prevTotal;
      histNextSum += nextTotal;
    }

    monthChanges.push({
      month,
      prevTotal,
      nextTotal,
      delta,
      pct,
      isHistorical,
      isNew,
      isMissing,
    });
  }

  const prevGroupMap = new Map(prev.groups.map((g) => [g.id, g]));
  const nextGroupMap = new Map(next.groups.map((g) => [g.id, g]));

  const newGroups = [];
  const topMovers = [];
  const largestDrops = [];

  for (const g of next.groups) {
    const prevG = prevGroupMap.get(g.id);
    if (!prevG) {
      newGroups.push({ id: g.id, name: g.name, total: g.total });
    }
    const prevTotal = prevG ? prevG.total : 0;
    const delta = g.total - prevTotal;
    if (delta > 0) {
      topMovers.push({
        id: g.id,
        name: g.name,
        prevTotal,
        nextTotal: g.total,
        delta,
        isNew: !prevG,
      });
    } else if (delta < 0) {
      largestDrops.push({
        id: g.id,
        name: g.name,
        prevTotal,
        nextTotal: g.total,
        delta,
      });
    }
  }

  const removedGroups = [];
  for (const prevG of prev.groups) {
    if (!nextGroupMap.has(prevG.id)) {
      removedGroups.push({ id: prevG.id, name: prevG.name, prevTotal: prevG.total });
      largestDrops.push({
        id: prevG.id,
        name: prevG.name,
        prevTotal: prevG.total,
        nextTotal: 0,
        delta: -prevG.total,
      });
    }
  }

  newGroups.sort((a, b) => b.total - a.total || a.id.localeCompare(b.id));
  removedGroups.sort((a, b) => b.prevTotal - a.prevTotal || a.id.localeCompare(b.id));
  topMovers.sort((a, b) => b.delta - a.delta || b.nextTotal - a.nextTotal || a.id.localeCompare(b.id));
  largestDrops.sort((a, b) => a.delta - b.delta || b.prevTotal - a.prevTotal || a.id.localeCompare(b.id));

  return {
    hasBaseline: true,
    totalRecords: makeMetricDelta(prev.totalRecords, next.totalRecords),
    includedGroups: makeMetricDelta(prev.includedGroups, next.includedGroups),
    totalGroups: makeMetricDelta(prev.totalGroups, next.totalGroups),
    endMonth: { prev: prev.endMonth, next: next.endMonth },
    monthsAdded,
    monthsRemoved,
    monthChanges,
    historicalTotals: makeMetricDelta(histPrevSum, histNextSum),
    newGroups,
    removedGroups,
    topMovers,
    largestDrops,
  };
}

function computeMedian(values) {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) return sorted[mid];
  return (sorted[mid - 1] + sorted[mid]) / 2;
}

function getMonthContributors(next, prev, month, limit = 3) {
  const nIdx = next.months.indexOf(month);
  if (nIdx < 0) return [];
  const pIdx = prev ? prev.months.indexOf(month) : -1;

  const contributors = [];
  for (const g of next.groups) {
    const nextVal = next.monthly[g.id]?.[nIdx] ?? 0;
    const prevVal = prev && pIdx >= 0 ? (prev.monthly[g.id]?.[pIdx] ?? 0) : 0;
    const delta = nextVal - prevVal;
    if (delta > 0) {
      contributors.push({ id: g.id, name: g.name, prevVal, nextVal, delta });
    }
  }
  contributors.sort((a, b) => b.delta - a.delta || b.nextVal - a.nextVal || a.id.localeCompare(b.id));
  return contributors.slice(0, limit);
}

export function detectAnomalies(next, prev, diff, thresholds = DEFAULT_THRESHOLDS) {
  const anomalies = [];

  if (diff.hasBaseline) {
    for (const mc of diff.monthChanges) {
      if (!mc.isHistorical) continue;
      if (mc.delta < thresholds.historicalMonthSpikeDelta) continue;
      if (mc.prevTotal > 0 && mc.delta / mc.prevTotal < thresholds.historicalMonthSpikePct) continue;

      const topContributors = getMonthContributors(next, prev, mc.month, 3);
      const contribStr = topContributors
        .map((c) => `${c.name} (+${c.delta})`)
        .join(", ");
      const pctStr =
        mc.prevTotal > 0 ? ` (${((mc.delta / mc.prevTotal) * 100).toFixed(1)}%)` : "";

      anomalies.push({
        code: "HISTORICAL_MONTH_SPIKE",
        severity: "warning",
        month: mc.month,
        message: `Historical month ${mc.month} spiked by +${mc.delta} records (${mc.prevTotal} -> ${mc.nextTotal}${pctStr})${contribStr ? `; top contributors: ${contribStr}` : ""}`,
        details: {
          prevTotal: mc.prevTotal,
          nextTotal: mc.nextTotal,
          delta: mc.delta,
          topContributors,
        },
      });
    }
  }

  // Recent / newly added month spike relative to trailing 12-month median
  const firstActiveIdx = Math.max(
    0,
    next.monthlyTotals.findIndex((v) => v > 0)
  );
  const recentSet = new Set([
    ...next.months.slice(-thresholds.recentGraceMonths),
    ...(diff.hasBaseline ? diff.monthsAdded || [] : []),
  ]);
  for (const month of next.months) {
    if (!recentSet.has(month)) continue;
    const idx = next.months.indexOf(month);
    const preceding = next.monthlyTotals.slice(Math.max(firstActiveIdx, idx - 12), idx);
    if (preceding.length < 3) continue;

    const median = computeMedian(preceding);
    const total = next.monthlyTotals[idx];
    if (
      median > 0 &&
      total >= thresholds.recentMonthSpikeMinTotal &&
      total >= median * thresholds.recentMonthSpikeMultiplier
    ) {
      const ratio = total / median;
      const topContributors = getMonthContributors(next, prev, month, 3);
      const contribStr = topContributors
        .map((c) => `${c.name} (+${c.delta})`)
        .join(", ");
      anomalies.push({
        code: "RECENT_MONTH_SPIKE",
        severity: "warning",
        month,
        message: `Recent month ${month} reached ${total} records (${ratio.toFixed(1)}x trailing ${preceding.length}-month median of ${median})${contribStr ? `; top contributors: ${contribStr}` : ""}`,
        details: {
          total,
          trailingMedian: median,
          ratio,
          topContributors,
        },
      });
    }
  }

  // Single-group single-month dump
  if (prev) {
    const prevMonthIdx = new Map(prev.months.map((m, idx) => [m, idx]));
    for (const g of next.groups) {
      const nextArr = next.monthly[g.id] || [];
      const prevArr = prev.monthly[g.id];
      for (let mIdx = 0; mIdx < next.months.length; mIdx++) {
        const month = next.months[mIdx];
        const nextVal = nextArr[mIdx] ?? 0;
        const pIdx = prevMonthIdx.get(month) ?? -1;
        const prevVal = prevArr && pIdx >= 0 ? (prevArr[pIdx] ?? 0) : 0;
        const delta = nextVal - prevVal;
        if (delta < thresholds.groupMonthDumpMinDelta) continue;

        const isJump =
          prevVal === 0 ||
          nextVal / prevVal >= thresholds.groupMonthDumpMultiplier ||
          delta >= thresholds.groupMonthDumpMinDelta * 2;
        if (!isJump) continue;

        anomalies.push({
          code: "GROUP_MONTH_DUMP",
          severity: "warning",
          month,
          message: `Group "${g.name}" (${g.id}) added +${delta} records in ${month} (${prevVal} -> ${nextVal})`,
          details: {
            groupId: g.id,
            groupName: g.name,
            prevVal,
            nextVal,
            delta,
          },
        });
      }
    }
  }

  return anomalies;
}

export function evaluateGuardrails(next, prev, stats, diff, thresholds = DEFAULT_THRESHOLDS) {
  const fatalErrors = [];
  const guardrailErrors = [];

  if (stats.rawRecords === 0) {
    fatalErrors.push(`Parsed 0 raw records from ${next.sourceFile}.`);
  }

  if (!stats.hasGroupField) {
    fatalErrors.push(
      `Schema error: no group field found (expected one of ${GROUP_FIELD_CANDIDATES.join(", ")}; detected: ${stats.detectedFields.join(", ") || "none"}).`
    );
  }

  if (!stats.hasDateField) {
    fatalErrors.push(
      `Schema error: no date field found (expected one of ${DATE_FIELD_CANDIDATES.join(", ")}; detected: ${stats.detectedFields.join(", ") || "none"}).`
    );
  }

  if (stats.rawRecords > 0) {
    const missingGroupRatio = stats.missingGroupRecords / stats.rawRecords;
    if (missingGroupRatio > thresholds.maxMissingGroupRatio) {
      fatalErrors.push(
        `Missing group ratio too high: ${(missingGroupRatio * 100).toFixed(1)}% (${stats.missingGroupRecords}/${stats.rawRecords} > ${(thresholds.maxMissingGroupRatio * 100).toFixed(0)}%).`
      );
    }

    const invalidDateRatio = stats.invalidDateRecords / stats.rawRecords;
    if (invalidDateRatio > thresholds.maxInvalidDateRatio) {
      fatalErrors.push(
        `Invalid date ratio too high: ${(invalidDateRatio * 100).toFixed(1)}% (${stats.invalidDateRecords}/${stats.rawRecords} > ${(thresholds.maxInvalidDateRatio * 100).toFixed(0)}%).`
      );
    }
  }

  if (next.totalRecords === 0) {
    fatalErrors.push("Dataset produced 0 valid records.");
  }

  const schemaErrors = validatePayloadSchema(next);
  for (const err of schemaErrors) {
    fatalErrors.push(`Schema validation error: ${err}`);
  }

  // Soft guardrails (bypassable with --force)
  if (stats.rawRecords < thresholds.minRawRecords) {
    guardrailErrors.push(
      `Raw record count (${stats.rawRecords}) is below minimum threshold (${thresholds.minRawRecords}).`
    );
  }

  if (next.totalRecords < thresholds.minValidRecords) {
    guardrailErrors.push(
      `Valid record count (${next.totalRecords}) is below minimum threshold (${thresholds.minValidRecords}).`
    );
  }

  if (next.includedGroups < thresholds.minIncludedGroups) {
    guardrailErrors.push(
      `Included group count (${next.includedGroups}) is below minimum threshold (${thresholds.minIncludedGroups}).`
    );
  }

  if (prev && diff.hasBaseline) {
    if (next.startMonth !== prev.startMonth) {
      guardrailErrors.push(
        `startMonth changed unexpectedly from ${prev.startMonth} to ${next.startMonth}.`
      );
    }

    if (next.endMonth < prev.endMonth) {
      guardrailErrors.push(
        `endMonth regressed backwards from ${prev.endMonth} to ${next.endMonth}.`
      );
    }

    if (diff.monthsRemoved.length > 0) {
      guardrailErrors.push(
        `Months present in baseline disappeared: ${diff.monthsRemoved.join(", ")}.`
      );
    }

    if (prev.totalRecords > 0 && diff.totalRecords.delta < 0) {
      const dropRatio = Math.abs(diff.totalRecords.delta) / prev.totalRecords;
      if (dropRatio > thresholds.maxTotalRecordsDropPct) {
        guardrailErrors.push(
          `totalRecords dropped by ${(dropRatio * 100).toFixed(2)}% (${prev.totalRecords.toLocaleString()} -> ${next.totalRecords.toLocaleString()}, max allowed -${(thresholds.maxTotalRecordsDropPct * 100).toFixed(1)}%).`
        );
      }
    }

    if (prev.includedGroups > 0 && diff.includedGroups.delta < 0) {
      const dropRatio = Math.abs(diff.includedGroups.delta) / prev.includedGroups;
      if (dropRatio > thresholds.maxIncludedGroupsDropPct) {
        guardrailErrors.push(
          `includedGroups dropped by ${(dropRatio * 100).toFixed(2)}% (${prev.includedGroups} -> ${next.includedGroups}, max allowed -${(thresholds.maxIncludedGroupsDropPct * 100).toFixed(1)}%).`
        );
      }
    }

    const zeroedMonths = [];
    const regressedHistoricalMonths = [];

    for (const mc of diff.monthChanges) {
      if (mc.isMissing) continue;
      if (mc.prevTotal >= thresholds.minCountForZeroOutCheck && mc.nextTotal === 0) {
        zeroedMonths.push(`${mc.month} (was ${mc.prevTotal})`);
      } else if (
        mc.isHistorical &&
        mc.prevTotal >= thresholds.minHistoricalMonthCountForRegression &&
        mc.nextTotal > 0 &&
        mc.delta < 0
      ) {
        const absDrop = Math.abs(mc.delta);
        const dropRatio = absDrop / mc.prevTotal;
        if (
          dropRatio > thresholds.maxHistoricalMonthDropPct &&
          absDrop >= thresholds.minHistoricalMonthAbsDrop
        ) {
          regressedHistoricalMonths.push(
            `${mc.month}: ${mc.prevTotal} -> ${mc.nextTotal} (-${(dropRatio * 100).toFixed(1)}%)`
          );
        }
      }
    }

    if (zeroedMonths.length > 0) {
      guardrailErrors.push(
        `Previously populated month(s) zeroed out: ${zeroedMonths.join(", ")}.`
      );
    }

    if (regressedHistoricalMonths.length > 0) {
      guardrailErrors.push(
        `Historical month(s) regressed sharply: ${regressedHistoricalMonths.join("; ")}.`
      );
    }

    if (diff.historicalTotals && diff.historicalTotals.prev > 0 && diff.historicalTotals.delta < 0) {
      const histDropRatio = Math.abs(diff.historicalTotals.delta) / diff.historicalTotals.prev;
      if (histDropRatio > thresholds.maxHistoricalTotalDropPct) {
        guardrailErrors.push(
          `Cumulative historical records dropped by ${(histDropRatio * 100).toFixed(2)}% (${diff.historicalTotals.prev.toLocaleString()} -> ${diff.historicalTotals.next.toLocaleString()}, max allowed -${(thresholds.maxHistoricalTotalDropPct * 100).toFixed(1)}%).`
        );
      }
    }
  }

  return { fatalErrors, guardrailErrors };
}

function formatSignedNumber(n) {
  if (n === null || n === undefined) return "N/A";
  const formatted = Math.abs(n).toLocaleString("en-US");
  if (n > 0) return `+${formatted}`;
  if (n < 0) return `-${formatted}`;
  return "0";
}

function formatPct(pct) {
  if (pct === null || pct === undefined) return "N/A";
  const val = (pct * 100).toFixed(2);
  return pct > 0 ? `+${val}%` : `${val}%`;
}

export function formatStepSummary(ctx) {
  const {
    status,
    next,
    prev,
    diff,
    anomalies = [],
    fatalErrors = [],
    guardrailErrors = [],
    force = false,
    errorMessage = null,
  } = ctx;

  const lines = [];
  if (status === "passed") {
    lines.push("## Ransomware.live Dataset Refresh — Passed");
  } else if (status === "forced") {
    lines.push("## Ransomware.live Dataset Refresh — Passed (Forced Override)");
  } else if (status === "fetch_failed") {
    lines.push("## Ransomware.live Dataset Refresh — Fetch Failed");
  } else {
    lines.push("## Ransomware.live Dataset Refresh — Validation Failed");
  }
  lines.push("");

  if (status === "fetch_failed") {
    lines.push(
      `Existing dataset was left untouched: ${errorMessage || "Upstream fetch failed."}`
    );
    lines.push("");
    return lines.join("\n");
  }

  if (status === "failed") {
    lines.push(
      "> [!CAUTION]",
      "> Validation failed — `site/data/ransomware-race.json` was **NOT** overwritten and live GitHub Pages remains unchanged."
    );
    lines.push("");
  } else if (status === "forced") {
    lines.push(
      "> [!WARNING]",
      "> One or more sanity guardrails were bypassed via `--force`."
    );
    lines.push("");
  }

  if (next) {
    lines.push("### Dataset Metrics");
    lines.push("");
    lines.push("| Metric | Previous | Current | Delta |");
    lines.push("| --- | ---: | ---: | ---: |");
    const tr = diff?.totalRecords;
    const ig = diff?.includedGroups;
    const tg = diff?.totalGroups;
    lines.push(
      `| Total Records | ${tr?.prev !== null && tr?.prev !== undefined ? tr.prev.toLocaleString("en-US") : "—"} | ${next.totalRecords.toLocaleString("en-US")} | ${tr?.delta !== null && tr?.delta !== undefined ? `${formatSignedNumber(tr.delta)} (${formatPct(tr.pct)})` : "Initial"} |`
    );
    lines.push(
      `| Included Groups (>= ${MIN_GROUP_TOTAL}) | ${ig?.prev !== null && ig?.prev !== undefined ? ig.prev.toLocaleString("en-US") : "—"} | ${next.includedGroups.toLocaleString("en-US")} | ${ig?.delta !== null && ig?.delta !== undefined ? `${formatSignedNumber(ig.delta)} (${formatPct(ig.pct)})` : "Initial"} |`
    );
    lines.push(
      `| Total Groups | ${tg?.prev !== null && tg?.prev !== undefined ? tg.prev.toLocaleString("en-US") : "—"} | ${next.totalGroups.toLocaleString("en-US")} | ${tg?.delta !== null && tg?.delta !== undefined ? `${formatSignedNumber(tg.delta)} (${formatPct(tg.pct)})` : "Initial"} |`
    );
    lines.push(
      `| Timeline | ${prev ? `${prev.startMonth}..${prev.endMonth}` : "—"} | ${next.startMonth}..${next.endMonth} | ${diff?.monthsAdded?.length ? `+${diff.monthsAdded.length} month(s)` : "Unchanged"} |`
    );
    lines.push(
      `| Source File | ${prev ? `\`${prev.sourceFile}\`` : "—"} | \`${next.sourceFile}\` | — |`
    );
    lines.push("");
  }

  if (fatalErrors.length > 0) {
    lines.push("### Fatal Validation Errors (Cannot Be Bypassed)");
    lines.push("");
    for (const err of fatalErrors) {
      lines.push(`- ${err}`);
    }
    lines.push("");
  }

  if (guardrailErrors.length > 0) {
    lines.push(
      force
        ? "### Bypassed Guardrails (`--force`)"
        : "### Guardrail Failures"
    );
    lines.push("");
    for (const err of guardrailErrors) {
      lines.push(`- ${err}`);
    }
    if (!force && fatalErrors.length === 0) {
      lines.push("");
      lines.push(
        "_If this drop or historical change is an intentional upstream cleanup on Ransomware.live, re-run the workflow manually via **Actions -> workflow_dispatch** with `force: true`._"
      );
    }
    lines.push("");
  }

  if (anomalies.length > 0) {
    lines.push("### Anomalies & Diagnostics");
    lines.push("");
    for (const a of anomalies) {
      lines.push(`- **[${a.code}]** ${a.message}`);
    }
    lines.push("");
  }

  if (diff) {
    lines.push("### Newly Appeared Groups");
    lines.push("");
    if (diff.newGroups.length === 0) {
      lines.push("_None this week._");
    } else {
      lines.push("| Group | ID | Total Posts |");
      lines.push("| --- | --- | ---: |");
      for (const g of diff.newGroups.slice(0, 20)) {
        lines.push(`| ${g.name} | \`${g.id}\` | ${g.total.toLocaleString("en-US")} |`);
      }
      if (diff.newGroups.length > 20) {
        lines.push(`| _...and ${diff.newGroups.length - 20} more_ | | |`);
      }
    }
    if (diff.removedGroups.length > 0) {
      lines.push("");
      lines.push(
        `**Removed groups (${diff.removedGroups.length}):** ${diff.removedGroups
          .slice(0, 10)
          .map((g) => `${g.name} (was ${g.prevTotal})`)
          .join(", ")}${diff.removedGroups.length > 10 ? `, ...and ${diff.removedGroups.length - 10} more` : ""}`
      );
    }
    lines.push("");

    lines.push("### Top Movers This Week");
    lines.push("");
    if (diff.topMovers.length === 0) {
      lines.push("_No increases this week._");
    } else {
      lines.push("| Group | Previous | Current | Weekly Delta |");
      lines.push("| --- | ---: | ---: | ---: |");
      for (const m of diff.topMovers.slice(0, 10)) {
        const tag = m.isNew ? " (new)" : "";
        lines.push(
          `| ${m.name}${tag} | ${m.prevTotal.toLocaleString("en-US")} | ${m.nextTotal.toLocaleString("en-US")} | +${m.delta.toLocaleString("en-US")} |`
        );
      }
    }
    lines.push("");
  }

  return lines.join("\n");
}

export function serializePayload(payload) {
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
  return lines.join("\n");
}

function writeSummaryIfConfigured(summaryFile, markdown) {
  if (!summaryFile) return;
  fs.mkdirSync(path.dirname(summaryFile), { recursive: true });
  fs.appendFileSync(summaryFile, `${markdown}\n`, "utf8");
}

function emitCiAnnotation(level, message) {
  if (process.env.GITHUB_ACTIONS === "true") {
    const escaped = String(message).replace(/\r?\n/g, " ");
    console.log(`::${level}::${escaped}`);
  }
}

export async function runBuild(options = {}) {
  const {
    refresh = false,
    force = false,
    out = path.join(ROOT_DIR, "site", "data", "ransomware-race.json"),
    baseline: rawBaselineOpt,
    cacheDir = path.join(ROOT_DIR, ".cache"),
    summaryFile = null,
    thresholds = DEFAULT_THRESHOLDS,
    sources = SOURCES,
    fetchImpl = globalThis.fetch,
    now = new Date(),
    logger = console,
  } = options;

  const baseline = rawBaselineOpt === false ? null : rawBaselineOpt ?? out;

  let prev = null;
  if (baseline && fs.existsSync(baseline)) {
    const rawBaseline = fs.readFileSync(baseline, "utf8");
    try {
      prev = JSON.parse(rawBaseline);
    } catch (err) {
      const msg = `Existing baseline JSON at ${baseline} is malformed: ${err.message}`;
      writeSummaryIfConfigured(
        summaryFile,
        formatStepSummary({ status: "failed", fatalErrors: [msg] })
      );
      emitCiAnnotation("error", msg);
      const error = new Error(msg);
      error.code = "FATAL_VALIDATION_ERROR";
      error.errors = [msg];
      throw error;
    }
  }

  let fetched;
  try {
    fetched = await fetchOrLoadSource(cacheDir, refresh, { sources, fetchImpl, logger });
  } catch (err) {
    writeSummaryIfConfigured(
      summaryFile,
      formatStepSummary({ status: "fetch_failed", errorMessage: err.message })
    );
    emitCiAnnotation("error", err.message);
    throw err;
  }

  const { src, raw } = fetched;
  const records = src.kind === "json" ? JSON.parse(raw) : parseCsv(raw);
  if (!Array.isArray(records) || records.length === 0) {
    const msg = `Parsed 0 records from ${src.name}`;
    writeSummaryIfConfigured(
      summaryFile,
      formatStepSummary({ status: "failed", prev, fatalErrors: [msg] })
    );
    emitCiAnnotation("error", msg);
    const error = new Error(msg);
    error.code = "FATAL_VALIDATION_ERROR";
    error.errors = [msg];
    throw error;
  }

  const { payload, stats } = buildDatasetFromRecords(records, {
    sourceName: src.name,
    now,
  });

  logger.log(
    `[parse] Parsed ${stats.rawRecords.toLocaleString()} raw records from ${src.name}`
  );
  logger.log(`[parse] Detected fields: ${stats.detectedFields.join(", ")}`);

  const diff = computeDatasetDiff(payload, prev, {
    recentGraceMonths: thresholds.recentGraceMonths,
  });
  const anomalies = detectAnomalies(payload, prev, diff, thresholds);
  const { fatalErrors, guardrailErrors } = evaluateGuardrails(
    payload,
    prev,
    stats,
    diff,
    thresholds
  );

  if (diff.hasBaseline) {
    logger.log(
      `[diff] totalRecords: ${prev.totalRecords.toLocaleString()} -> ${payload.totalRecords.toLocaleString()} (${formatSignedNumber(diff.totalRecords.delta)}, ${formatPct(diff.totalRecords.pct)}) | ` +
        `includedGroups: ${prev.includedGroups} -> ${payload.includedGroups} (${formatSignedNumber(diff.includedGroups.delta)}) | ` +
        `newGroups: ${diff.newGroups.length} | removedGroups: ${diff.removedGroups.length}`
    );
  } else {
    logger.log("[diff] No baseline file found; skipping historical diff checks.");
  }

  for (const anomaly of anomalies) {
    logger.warn(`[anomaly:${anomaly.code}] ${anomaly.message}`);
    emitCiAnnotation("warning", `[${anomaly.code}] ${anomaly.message}`);
  }

  if (fatalErrors.length > 0) {
    for (const err of fatalErrors) {
      logger.error(`[guardrail:fatal] ${err}`);
      emitCiAnnotation("error", err);
    }
    for (const err of guardrailErrors) {
      logger.error(`[guardrail] ${err}`);
      emitCiAnnotation("error", err);
    }
    writeSummaryIfConfigured(
      summaryFile,
      formatStepSummary({
        status: "failed",
        next: payload,
        prev,
        diff,
        anomalies,
        fatalErrors,
        guardrailErrors,
        force,
      })
    );
    const error = new Error(
      `Fatal dataset validation failed (existing output preserved): ${fatalErrors.join(" | ")}`
    );
    error.code = "FATAL_VALIDATION_ERROR";
    error.errors = [...fatalErrors, ...guardrailErrors];
    throw error;
  }

  if (guardrailErrors.length > 0 && !force) {
    for (const err of guardrailErrors) {
      logger.error(`[guardrail] ${err}`);
      emitCiAnnotation("error", err);
    }
    writeSummaryIfConfigured(
      summaryFile,
      formatStepSummary({
        status: "failed",
        next: payload,
        prev,
        diff,
        anomalies,
        fatalErrors,
        guardrailErrors,
        force,
      })
    );
    const error = new Error(
      `Dataset guardrails failed (existing output preserved; pass --force to override): ${guardrailErrors.join(" | ")}`
    );
    error.code = "GUARDRAIL_FAILED";
    error.errors = guardrailErrors;
    throw error;
  }

  if (guardrailErrors.length > 0 && force) {
    for (const err of guardrailErrors) {
      logger.warn(`[guardrail:forced] Bypassed via --force: ${err}`);
      emitCiAnnotation("warning", `Bypassed via --force: ${err}`);
    }
  }

  const serialized = serializePayload(payload);
  fs.mkdirSync(path.dirname(out), { recursive: true });
  const tmpPath = `${out}.tmp.${process.pid}.${Date.now()}`;
  try {
    fs.writeFileSync(tmpPath, serialized, "utf8");
    fs.renameSync(tmpPath, out);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // ignore cleanup failure
    }
    throw err;
  }

  writeSummaryIfConfigured(
    summaryFile,
    formatStepSummary({
      status: guardrailErrors.length > 0 && force ? "forced" : "passed",
      next: payload,
      prev,
      diff,
      anomalies,
      fatalErrors,
      guardrailErrors,
      force,
    })
  );

  const fileStats = fs.statSync(out);
  logger.log(`[build] Wrote ${out} (${(fileStats.size / 1024).toFixed(1)} KB)`);
  logger.log(
    `[stats] Valid records (${START_MONTH}..${payload.endMonth}): ${stats.validRecords.toLocaleString()} | ` +
      `Pre-2020: ${stats.pre2020Records} | Invalid date: ${stats.invalidDateRecords} | ` +
      `Future date: ${stats.futureDateRecords} | Missing group: ${stats.missingGroupRecords} | Deduped: ${stats.duplicateRecords}`
  );
  logger.log(
    `[stats] Groups: ${payload.includedGroups} included (>= ${MIN_GROUP_TOTAL} posts) out of ${payload.totalGroups} total`
  );
  logger.log("[top15] Overall leaders:");
  for (const g of payload.groups.slice(0, 15)) {
    logger.log(`  - ${g.name} (${g.id}): ${g.total.toLocaleString()}`);
  }

  return { payload, stats, diff, anomalies, guardrailErrors };
}

export async function main(argv = process.argv.slice(2)) {
  const opts = parseArgs(argv);
  await runBuild(opts);
}

function isDirectScriptRun() {
  if (!process.argv[1]) return false;
  let entryPath;
  let selfPath;
  try {
    entryPath = fs.realpathSync(process.argv[1]);
    selfPath = fs.realpathSync(__filename);
  } catch {
    entryPath = path.resolve(process.argv[1]);
    selfPath = path.resolve(__filename);
  }
  if (process.platform === "win32") {
    return entryPath.toLowerCase() === selfPath.toLowerCase();
  }
  return entryPath === selfPath;
}

if (isDirectScriptRun()) {
  main().catch((err) => {
    console.error("[error]", err.message);
    process.exit(1);
  });
}
