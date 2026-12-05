import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  SOURCES,
  buildDatasetFromRecords,
  computeDatasetDiff,
  detectAnomalies,
  evaluateGuardrails,
  runBuild,
  validatePayloadSchema,
} from "../scripts/build-dataset.mjs";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, "..");
const FIXTURES_DIR = path.join(__dirname, "fixtures");

const FIXED_NOW = new Date("2026-01-15T12:00:00.000Z");

let tempRoot;

function readFixture(name) {
  return fs.readFileSync(path.join(FIXTURES_DIR, name), "utf8");
}

function makeSilentLogger() {
  const logs = [];
  const warns = [];
  const errors = [];
  return {
    logs,
    warns,
    errors,
    log: (...args) => logs.push(args.join(" ")),
    warn: (...args) => warns.push(args.join(" ")),
    error: (...args) => errors.push(args.join(" ")),
  };
}

function makeFetchMock(handlers) {
  const calls = [];
  const fetchImpl = async (url) => {
    calls.push(url);
    const entry = handlers[url];
    if (!entry) {
      return {
        status: 404,
        ok: false,
        text: async () => "Not Found",
      };
    }
    const status = entry.status ?? 200;
    return {
      status,
      ok: status >= 200 && status < 300,
      text: async () => entry.body,
    };
  };
  return { fetchImpl, calls };
}

function makeCaseDir(prefix) {
  return fs.mkdtempSync(path.join(tempRoot, `${prefix}-`));
}

async function seedBaseline(caseDir) {
  const outPath = path.join(caseDir, "ransomware-race.json");
  const cacheDir = path.join(caseDir, "cache");
  const baselineRaw = readFixture("posts-baseline.json");
  const { fetchImpl } = makeFetchMock({
    [SOURCES[0].url]: { status: 200, body: baselineRaw },
  });
  await runBuild({
    refresh: true,
    out: outPath,
    cacheDir,
    fetchImpl,
    now: FIXED_NOW,
    logger: makeSilentLogger(),
  });
  const sentinelBytes = fs.readFileSync(outPath, "utf8");
  return { outPath, cacheDir, sentinelBytes };
}

before(() => {
  tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "ransomware-race-test-"));
});

after(() => {
  if (tempRoot && fs.existsSync(tempRoot)) {
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
});

test("healthy weekly update passes, writes atomically, computes diff, and writes step summary", async () => {
  const caseDir = makeCaseDir("healthy");
  const { outPath, cacheDir } = await seedBaseline(caseDir);
  const summaryFile = path.join(caseDir, "summary.md");
  const logger = makeSilentLogger();

  const { fetchImpl } = makeFetchMock({
    [SOURCES[0].url]: { status: 200, body: readFixture("posts-healthy-update.json") },
  });

  const result = await runBuild({
    refresh: true,
    out: outPath,
    cacheDir,
    summaryFile,
    fetchImpl,
    now: FIXED_NOW,
    logger,
  });

  assert.equal(result.payload.totalRecords, 130);
  assert.equal(result.payload.includedGroups, 7);
  assert.equal(result.diff.totalRecords.delta, 10);
  assert.equal(result.diff.includedGroups.delta, 1);
  assert.deepEqual(
    result.diff.newGroups.map((g) => g.id),
    ["lynx"]
  );
  assert.deepEqual(
    result.diff.topMovers.map((m) => [m.id, m.delta]),
    [
      ["lynx", 6],
      ["qilin", 3],
      ["akira", 1],
    ]
  );

  // No leftover temp files in output directory
  const leftoverTmps = fs.readdirSync(caseDir).filter((f) => f.includes(".tmp."));
  assert.deepEqual(leftoverTmps, []);

  // Verify schema of written file
  const written = JSON.parse(fs.readFileSync(outPath, "utf8"));
  assert.deepEqual(validatePayloadSchema(written), []);

  // Verify Markdown step summary
  const summary = fs.readFileSync(summaryFile, "utf8");
  assert.match(summary, /Passed/);
  assert.match(summary, /\+10/);
  assert.match(summary, /Lynx/);
  assert.match(summary, /Qilin/);
  assert.match(summary, /Akira/);
});

test("truncated feed fails guardrail and preserves existing output byte-for-byte", async () => {
  const caseDir = makeCaseDir("truncated");
  const { outPath, cacheDir, sentinelBytes } = await seedBaseline(caseDir);
  const summaryFile = path.join(caseDir, "summary.md");
  const logger = makeSilentLogger();

  const { fetchImpl } = makeFetchMock({
    [SOURCES[0].url]: { status: 200, body: readFixture("posts-truncated.json") },
  });

  await assert.rejects(
    () =>
      runBuild({
        refresh: true,
        out: outPath,
        cacheDir,
        summaryFile,
        fetchImpl,
        now: FIXED_NOW,
        logger,
      }),
    (err) => err.code === "GUARDRAIL_FAILED"
  );

  assert.equal(fs.readFileSync(outPath, "utf8"), sentinelBytes);
  const summary = fs.readFileSync(summaryFile, "utf8");
  assert.match(summary, /Validation Failed/);
  assert.match(summary, /below minimum threshold/);
});

test("schema changes and bad date ratios trigger fatal errors even when --force is enabled", async () => {
  for (const fixtureName of ["posts-schema-changed.json", "posts-bad-dates.json"]) {
    const caseDir = makeCaseDir("schema");
    const { outPath, cacheDir, sentinelBytes } = await seedBaseline(caseDir);
    const summaryFile = path.join(caseDir, "summary.md");

    const { fetchImpl } = makeFetchMock({
      [SOURCES[0].url]: { status: 200, body: readFixture(fixtureName) },
    });

    await assert.rejects(
      () =>
        runBuild({
          refresh: true,
          force: true,
          out: outPath,
          cacheDir,
          summaryFile,
          fetchImpl,
          now: FIXED_NOW,
          logger: makeSilentLogger(),
        }),
      (err) => err.code === "FATAL_VALIDATION_ERROR"
    );

    assert.equal(fs.readFileSync(outPath, "utf8"), sentinelBytes);
    const summary = fs.readFileSync(summaryFile, "utf8");
    assert.match(summary, /Fatal Validation Errors/);
  }
});

test("HTTP 429 fallback and invalid container fallback succeed on victims.csv", async () => {
  const caseDir = makeCaseDir("fallback-429");
  const { outPath, cacheDir } = await seedBaseline(caseDir);

  // Case A: posts.json 429, victims.json 429, victims.csv 200
  const mock429 = makeFetchMock({
    [SOURCES[0].url]: { status: 429, body: "Rate limit exceeded" },
    [SOURCES[1].url]: { status: 429, body: "Rate limit exceeded" },
    [SOURCES[2].url]: { status: 200, body: readFixture("victims-fallback.csv") },
  });

  const resA = await runBuild({
    refresh: true,
    out: outPath,
    cacheDir,
    fetchImpl: mock429.fetchImpl,
    now: FIXED_NOW,
    logger: makeSilentLogger(),
  });

  assert.equal(resA.payload.sourceFile, "victims.csv");
  assert.equal(resA.payload.totalRecords, 130);
  assert.equal(resA.payload.includedGroups, 7);
  assert.equal(mock429.calls.length, 3);

  // Case B: empty JSON array [] falls through to victims.csv
  const mockEmptyJson = makeFetchMock({
    [SOURCES[0].url]: { status: 200, body: "[]" },
    [SOURCES[1].url]: { status: 200, body: "<html><body>Cloudflare</body></html>" },
    [SOURCES[2].url]: { status: 200, body: readFixture("victims-fallback.csv") },
  });

  const resB = await runBuild({
    refresh: true,
    out: outPath,
    cacheDir,
    fetchImpl: mockEmptyJson.fetchImpl,
    now: FIXED_NOW,
    logger: makeSilentLogger(),
  });
  assert.equal(resB.payload.sourceFile, "victims.csv");

  // Case C: HTML disguised as CSV on victims.csv causes all-sources failure without overwriting
  const sentinelBytes = fs.readFileSync(outPath, "utf8");
  const summaryFile = path.join(caseDir, "summary.md");
  const mockAllFail = makeFetchMock({
    [SOURCES[0].url]: { status: 429, body: "429" },
    [SOURCES[1].url]: { status: 429, body: "429" },
    [SOURCES[2].url]: { status: 200, body: "<!DOCTYPE html><html>Rate limited</html>" },
  });

  await assert.rejects(
    () =>
      runBuild({
        refresh: true,
        out: outPath,
        cacheDir,
        summaryFile,
        fetchImpl: mockAllFail.fetchImpl,
        now: FIXED_NOW,
        logger: makeSilentLogger(),
      }),
    /All Ransomware\.live sources failed/
  );
  assert.equal(fs.readFileSync(outPath, "utf8"), sentinelBytes);
  assert.match(fs.readFileSync(summaryFile, "utf8"), /Fetch Failed/);
});

test("sudden totalRecords drop (>5%) and includedGroups drop (>5%) fail without overwriting", async () => {
  const baselineRecords = JSON.parse(readFixture("posts-baseline.json"));

  // Drop 10 records (8.33%) across recent month 2025-12 while keeping all 6 groups >= 5
  {
    const caseDir = makeCaseDir("drop-records");
    const { outPath, cacheDir, sentinelBytes } = await seedBaseline(caseDir);
    let dropped = 0;
    const thinned = baselineRecords.filter((r) => {
      if (r.discovered.startsWith("2025-12") && dropped < 10) {
        dropped++;
        return false;
      }
      return true;
    });
    const { fetchImpl } = makeFetchMock({
      [SOURCES[0].url]: { status: 200, body: JSON.stringify(thinned) },
    });

    await assert.rejects(
      () =>
        runBuild({
          refresh: true,
          out: outPath,
          cacheDir,
          fetchImpl,
          now: FIXED_NOW,
          logger: makeSilentLogger(),
        }),
      (err) => err.code === "GUARDRAIL_FAILED" && err.errors.some((e) => e.includes("totalRecords dropped"))
    );
    assert.equal(fs.readFileSync(outPath, "utf8"), sentinelBytes);
  }

  // Drop includedGroups by removing 1 of 6 groups (16.7%) while keeping totalRecords >= baseline via extra recent posts
  {
    const caseDir = makeCaseDir("drop-groups");
    const { outPath, cacheDir, sentinelBytes } = await seedBaseline(caseDir);
    const withoutMedusa = baselineRecords.filter((r) => r.group_name !== "medusa");
    for (let i = 1; i <= 20; i++) {
      withoutMedusa.push({
        post_title: `Extra-Q-${i}`,
        group_name: "qilin",
        discovered: "2025-12-28",
      });
    }
    const { fetchImpl } = makeFetchMock({
      [SOURCES[0].url]: { status: 200, body: JSON.stringify(withoutMedusa) },
    });

    await assert.rejects(
      () =>
        runBuild({
          refresh: true,
          out: outPath,
          cacheDir,
          fetchImpl,
          now: FIXED_NOW,
          logger: makeSilentLogger(),
        }),
      (err) =>
        err.code === "GUARDRAIL_FAILED" && err.errors.some((e) => e.includes("includedGroups dropped"))
    );
    assert.equal(fs.readFileSync(outPath, "utf8"), sentinelBytes);
  }
});

test("historical month zero-out, historical regression, and endMonth regression fail safely", async () => {
  const baselineRecords = JSON.parse(readFixture("posts-baseline.json"));

  // 1. Historical month zero-out (remove all 2025-08 records, add 25 in 2025-12 so totalRecords actually increases)
  {
    const caseDir = makeCaseDir("hist-zero");
    const { outPath, cacheDir, sentinelBytes } = await seedBaseline(caseDir);
    const modified = baselineRecords.filter((r) => !r.discovered.startsWith("2025-08"));
    for (let i = 1; i <= 25; i++) {
      modified.push({
        post_title: `Pad-Dec-${i}`,
        group_name: "qilin",
        discovered: "2025-12-29",
      });
    }
    const { fetchImpl } = makeFetchMock({
      [SOURCES[0].url]: { status: 200, body: JSON.stringify(modified) },
    });

    await assert.rejects(
      () =>
        runBuild({
          refresh: true,
          out: outPath,
          cacheDir,
          fetchImpl,
          now: FIXED_NOW,
          logger: makeSilentLogger(),
        }),
      (err) => err.code === "GUARDRAIL_FAILED" && err.errors.some((e) => e.includes("zeroed out"))
    );
    assert.equal(fs.readFileSync(outPath, "utf8"), sentinelBytes);
  }

  // 2. Historical month sharp regression (2025-08 drops from 20 -> 8 = -60%, padded in 2025-12)
  {
    const caseDir = makeCaseDir("hist-regress");
    const { outPath, cacheDir, sentinelBytes } = await seedBaseline(caseDir);
    let removed = 0;
    const modified = baselineRecords.filter((r) => {
      if (r.discovered.startsWith("2025-08") && removed < 12) {
        removed++;
        return false;
      }
      return true;
    });
    for (let i = 1; i <= 15; i++) {
      modified.push({
        post_title: `Pad-Dec-Reg-${i}`,
        group_name: "akira",
        discovered: "2025-12-29",
      });
    }
    const { fetchImpl } = makeFetchMock({
      [SOURCES[0].url]: { status: 200, body: JSON.stringify(modified) },
    });

    await assert.rejects(
      () =>
        runBuild({
          refresh: true,
          out: outPath,
          cacheDir,
          fetchImpl,
          now: FIXED_NOW,
          logger: makeSilentLogger(),
        }),
      (err) =>
        err.code === "GUARDRAIL_FAILED" &&
        err.errors.some((e) => e.includes("Historical month(s) regressed sharply"))
    );
    assert.equal(fs.readFileSync(outPath, "utf8"), sentinelBytes);
  }

  // 3. endMonth backward regression (remove 2025-12, pad 2025-11 so totalRecords stays high)
  {
    const caseDir = makeCaseDir("endmonth-regress");
    const { outPath, cacheDir, sentinelBytes } = await seedBaseline(caseDir);
    const modified = baselineRecords.filter((r) => !r.discovered.startsWith("2025-12"));
    for (let i = 1; i <= 25; i++) {
      modified.push({
        post_title: `Pad-Nov-${i}`,
        group_name: "play",
        discovered: "2025-11-28",
      });
    }
    const { fetchImpl } = makeFetchMock({
      [SOURCES[0].url]: { status: 200, body: JSON.stringify(modified) },
    });

    await assert.rejects(
      () =>
        runBuild({
          refresh: true,
          out: outPath,
          cacheDir,
          fetchImpl,
          now: FIXED_NOW,
          logger: makeSilentLogger(),
        }),
      (err) =>
        err.code === "GUARDRAIL_FAILED" && err.errors.some((e) => e.includes("endMonth regressed"))
    );
    assert.equal(fs.readFileSync(outPath, "utf8"), sentinelBytes);
  }
});

test("--force overrides diff guardrails via runBuild and CLI subprocess", async () => {
  const baselineRecords = JSON.parse(readFixture("posts-baseline.json"));
  const caseDir = makeCaseDir("force-cli");
  const { outPath, cacheDir } = await seedBaseline(caseDir);
  const summaryFile = path.join(caseDir, "summary.md");

  // Drop 12 records (>5%) to simulate a legitimate upstream cleanup
  let dropped = 0;
  const cleaned = baselineRecords.filter((r) => {
    if (r.discovered.startsWith("2025-12") && dropped < 12) {
      dropped++;
      return false;
    }
    return true;
  });
  fs.writeFileSync(path.join(cacheDir, "posts.json"), JSON.stringify(cleaned), "utf8");

  // CLI without --force must fail and preserve baseline
  const failProc = spawnSync(
    process.execPath,
    [
      path.join(ROOT_DIR, "scripts", "build-dataset.mjs"),
      "--out",
      outPath,
      "--cache-dir",
      cacheDir,
      "--summary-file",
      summaryFile,
    ],
    { encoding: "utf8" }
  );
  assert.notEqual(failProc.status, 0, "expected non-zero exit code without --force");
  assert.equal(JSON.parse(fs.readFileSync(outPath, "utf8")).totalRecords, 120);

  // CLI with --force must succeed and update output
  const passProc = spawnSync(
    process.execPath,
    [
      path.join(ROOT_DIR, "scripts", "build-dataset.mjs"),
      "--force",
      "--out",
      outPath,
      "--cache-dir",
      cacheDir,
      "--summary-file",
      summaryFile,
    ],
    { encoding: "utf8" }
  );
  assert.equal(passProc.status, 0, passProc.stderr);
  assert.equal(JSON.parse(fs.readFileSync(outPath, "utf8")).totalRecords, 108);
  assert.match(fs.readFileSync(summaryFile, "utf8"), /Forced Override/);
});

test("detectAnomalies flags historical backfills, recent spikes, and single-group dumps without blocking", async () => {
  const baselineRecords = JSON.parse(readFixture("posts-baseline.json"));
  const caseDir = makeCaseDir("anomalies");
  const { outPath, cacheDir } = await seedBaseline(caseDir);
  const summaryFile = path.join(caseDir, "summary.md");
  const logger = makeSilentLogger();

  const spikedRecords = [...baselineRecords];
  // 1) Historical month backfill in 2025-08 (+120 from clop)
  for (let i = 1; i <= 120; i++) {
    spikedRecords.push({
      post_title: `Backfill-Aug-${i}`,
      group_name: "clop",
      discovered: "2025-08-19",
    });
  }
  // 2) Massive single-group dump & recent month spike in 2025-12 (+310 from qilin; trailing median is 20, total becomes 330 >= 300 and >= 3x median)
  for (let i = 1; i <= 310; i++) {
    spikedRecords.push({
      post_title: `Dump-Dec-${i}`,
      group_name: "qilin",
      discovered: "2025-12-30",
    });
  }

  const { fetchImpl } = makeFetchMock({
    [SOURCES[0].url]: { status: 200, body: JSON.stringify(spikedRecords) },
  });

  const result = await runBuild({
    refresh: true,
    out: outPath,
    cacheDir,
    summaryFile,
    fetchImpl,
    now: FIXED_NOW,
    logger,
  });

  const codes = new Set(result.anomalies.map((a) => a.code));
  assert.ok(codes.has("HISTORICAL_MONTH_SPIKE"), "expected HISTORICAL_MONTH_SPIKE");
  assert.ok(codes.has("RECENT_MONTH_SPIKE"), "expected RECENT_MONTH_SPIKE");
  assert.ok(codes.has("GROUP_MONTH_DUMP"), "expected GROUP_MONTH_DUMP");

  assert.ok(logger.warns.some((w) => w.includes("HISTORICAL_MONTH_SPIKE")));
  const summary = fs.readFileSync(summaryFile, "utf8");
  assert.match(summary, /Anomalies & Diagnostics/);
  assert.match(summary, /HISTORICAL_MONTH_SPIKE/);
  assert.match(summary, /RECENT_MONTH_SPIKE/);
  assert.match(summary, /GROUP_MONTH_DUMP/);
});

test("live site/data/ransomware-race.json passes schema validation", () => {
  const livePath = path.join(ROOT_DIR, "site", "data", "ransomware-race.json");
  const livePayload = JSON.parse(fs.readFileSync(livePath, "utf8"));
  const schemaErrors = validatePayloadSchema(livePayload);
  assert.deepEqual(schemaErrors, []);

  // Also verify self-diff produces zero guardrails or anomalies
  const diff = computeDatasetDiff(livePayload, livePayload);
  const anomalies = detectAnomalies(livePayload, livePayload, diff);
  const { fatalErrors, guardrailErrors } = evaluateGuardrails(
    livePayload,
    livePayload,
    {
      rawRecords: livePayload.totalRecords,
      validRecords: livePayload.totalRecords,
      missingGroupRecords: 0,
      invalidDateRecords: 0,
      detectedFields: ["group_name", "discovered", "post_title"],
      hasGroupField: true,
      hasDateField: true,
    },
    diff
  );
  assert.deepEqual(fatalErrors, []);
  assert.deepEqual(guardrailErrors, []);
  assert.equal(anomalies.length, 0);
});
