// Trains and evaluates the detector. Usage: npx tsx src/train.ts
import { readFileSync, writeFileSync } from "node:fs";
import { RandomForestClassifier } from "ml-random-forest";
import { DecisionTreeClassifier } from "ml-cart";
import { extract, FEATURES, signatureBaseline } from "./features.js";
import type { Sample } from "./build-dataset.js";

type Row = { s: Sample; x: number[]; y: number };
const data: Sample[] = JSON.parse(readFileSync("data/dataset.json", "utf8"));
const rows: Row[] = data.map((s) => ({ s, x: extract(s), y: s.label }));
const SPLIT_DATE = "2026-08-01"; // Lazarus/PolinRider wave before, DEV#POPPER after

function rng(seed: number) {
  let a = seed >>> 0;
  return () => ((a = (a * 1664525 + 1013904223) >>> 0) / 2 ** 32);
}

function oversample(train: Row[], seed: number): Row[] {
  // balance classes by repeating malicious examples (the dataset is ~3% malicious)
  const pos = train.filter((r) => r.y === 1), neg = train.filter((r) => r.y === 0);
  if (!pos.length) return train;
  const r = rng(seed), out = [...train];
  const target = Math.floor(neg.length / 3);
  for (let i = pos.length; i < target; i++) out.push(pos[Math.floor(r() * pos.length)]);
  return out;
}

const cols = (x: number[][], keep: number[]) => x.map((v) => keep.map((i) => v[i]));
const ALL = FEATURES.map((_, i) => i);
const NO_PROVENANCE = FEATURES.map((f, i) => (f.family === "provenance" ? -1 : i)).filter((i) => i >= 0);

function trainRF(train: Row[], keep: number[], seed: number) {
  const t = oversample(train, seed);
  const rf = new RandomForestClassifier({ nEstimators: 100, maxFeatures: 0.6, replacement: false, noOOB: true, seed, useSampleBagging: true, treeOptions: { maxDepth: 8, minNumSamples: 2 } });
  rf.train(cols(t.map((r) => r.x), keep), t.map((r) => r.y));
  return rf;
}
function scoreRF(rf: RandomForestClassifier, test: Row[], keep: number[]) {
  return rf.predictProbability(cols(test.map((r) => r.x), keep), 1) as number[];
}
function trainDT(train: Row[], keep: number[], seed: number) {
  const t = oversample(train, seed);
  const dt = new DecisionTreeClassifier({ maxDepth: 6, minNumSamples: 2 });
  dt.train(cols(t.map((r) => r.x), keep), t.map((r) => r.y));
  return dt;
}

interface Metrics { tp: number; fp: number; tn: number; fn: number; precision: number; recall: number; f1: number; fpr: number; prAuc?: number }
function metrics(y: number[], score: number[], thr = 0.5): Metrics {
  let tp = 0, fp = 0, tn = 0, fn = 0;
  y.forEach((t, i) => { const p = score[i] >= thr ? 1 : 0; if (p && t) tp++; else if (p && !t) fp++; else if (!p && t) fn++; else tn++; });
  const precision = tp + fp ? tp / (tp + fp) : 0, recall = tp + fn ? tp / (tp + fn) : 0;
  return { tp, fp, tn, fn, precision: +precision.toFixed(3), recall: +recall.toFixed(3),
    f1: +(precision + recall ? (2 * precision * recall) / (precision + recall) : 0).toFixed(3), fpr: +(fp / (fp + tn || 1)).toFixed(4) };
}
function averagePrecision(y: number[], score: number[]): number {
  const idx = score.map((s, i) => [s, y[i]] as const).sort((a, b) => b[0] - a[0]);
  const P = y.filter(Boolean).length; let tp = 0, ap = 0;
  idx.forEach(([, t], k) => { if (t) { tp++; ap += tp / (k + 1); } });
  return P ? +(ap / P).toFixed(3) : 0;
}
function prCurve(y: number[], score: number[]) {
  const pts: { recall: number; precision: number; threshold: number }[] = [];
  for (let thr = 0.05; thr <= 0.951; thr += 0.05) {
    const m = metrics(y, score, thr);
    pts.push({ threshold: +thr.toFixed(2), recall: m.recall, precision: m.tp + m.fp ? m.precision : 1 });
  }
  return pts;
}

// ---------- 1. stratified 5-fold cross-validation, repeated over 3 seeds ----------
function crossValidate(keep: number[], seeds = [1, 2, 3]) {
  const oofRF = new Array(rows.length).fill(0), oofDT = new Array(rows.length).fill(0);
  for (const seed of seeds) {
    const r = rng(seed * 97);
    const order = rows.map((_, i) => i).sort(() => r() - 0.5);
    const pos = order.filter((i) => rows[i].y === 1), neg = order.filter((i) => rows[i].y === 0);
    const fold = new Array(rows.length);
    pos.forEach((i, k) => (fold[i] = k % 5)); neg.forEach((i, k) => (fold[i] = k % 5));
    for (let f = 0; f < 5; f++) {
      const trainRows = rows.filter((_, i) => fold[i] !== f), testIdx = rows.map((_, i) => i).filter((i) => fold[i] === f);
      const t0 = Date.now();
      const rf = trainRF(trainRows, keep, seed * 10 + f), dt = trainDT(trainRows, keep, seed * 10 + f);
      console.error(`cv seed ${seed} fold ${f} keep ${keep.length} ${Date.now() - t0}ms`);
      const testRows = testIdx.map((i) => rows[i]);
      const p = scoreRF(rf, testRows, keep), d = dt.predict(cols(testRows.map((r) => r.x), keep));
      testIdx.forEach((i, k) => { oofRF[i] += p[k] / seeds.length; oofDT[i] += d[k] / seeds.length; });
    }
  }
  return { oofRF, oofDT };
}

const y = rows.map((r) => r.y);
const cv = crossValidate(ALL);
const cvAblation = crossValidate(NO_PROVENANCE);
const sig = rows.map((r) => signatureBaseline(r.s));

// ---------- 2. temporal / cross-campaign test: train on June wave, test on the unseen DEV#POPPER wave ----------
const before = rows.filter((r) => r.s.date < SPLIT_DATE), after = rows.filter((r) => r.s.date >= SPLIT_DATE);
const rfT = trainRF(before, ALL, 7), dtT = trainDT(before, ALL, 7), rfTa = trainRF(before, NO_PROVENANCE, 7);
const yT = after.map((r) => r.y);
const pT = scoreRF(rfT, after, ALL), dT = dtT.predict(cols(after.map((r) => r.x), ALL)), pTa = scoreRF(rfTa, after, NO_PROVENANCE);
const sT = after.map((r) => signatureBaseline(r.s));

// ---------- 3. final model on all data, with feature importance ----------
const final = trainRF(rows, ALL, 42);
const importance = (final as any).featureImportance() as number[];
const imp = FEATURES.map((f, i) => ({ key: f.key, family: f.family, label: f.label, importance: +importance[i].toFixed(4) }))
  .sort((a, b) => b.importance - a.importance);

const results = {
  dataset: {
    total: rows.length, malicious: y.filter(Boolean).length, benign: y.filter((v) => !v).length,
    byCampaign: data.reduce((m: Record<string, number>, s) => (s.label ? ((m[s.campaign] = (m[s.campaign] || 0) + 1), m) : m), {}),
    byKind: data.reduce((m: Record<string, number>, s) => { const k = s.path.split("/").pop()!; if (s.label) m[k] = (m[k] || 0) + 1; return m; }, {}),
    repos: [...new Set(data.map((s) => s.repo))].length,
    temporal: { trainSize: before.length, trainMalicious: before.filter((r) => r.y).length, testSize: after.length, testMalicious: yT.filter(Boolean).length },
  },
  crossValidation: {
    randomForest: { ...metrics(y, cv.oofRF), prAuc: averagePrecision(y, cv.oofRF) },
    decisionTree: { ...metrics(y, cv.oofDT), prAuc: averagePrecision(y, cv.oofDT) },
    signatureScan: { ...metrics(y, sig), prAuc: averagePrecision(y, sig) },
    randomForestNoProvenance: { ...metrics(y, cvAblation.oofRF), prAuc: averagePrecision(y, cvAblation.oofRF) },
  },
  temporal: {
    randomForest: { ...metrics(yT, pT), prAuc: averagePrecision(yT, pT) },
    decisionTree: { ...metrics(yT, dT), prAuc: averagePrecision(yT, dT) },
    signatureScan: { ...metrics(yT, sT), prAuc: averagePrecision(yT, sT) },
    randomForestNoProvenance: { ...metrics(yT, pTa), prAuc: averagePrecision(yT, pTa) },
  },
  prCurve: { randomForest: prCurve(y, cv.oofRF), decisionTree: prCurve(y, cv.oofDT) },
  importance: imp,
  missedInTemporal: after.filter((r, i) => r.y === 1 && pT[i] < 0.5).map((r) => r.s.id),
  falseAlarmsInCV: rows.filter((r, i) => r.y === 0 && cv.oofRF[i] >= 0.5).map((r) => r.s.id),
};
writeFileSync("reports/results.json", JSON.stringify(results, null, 2));
writeFileSync("models/model.json", JSON.stringify({ features: FEATURES.map((f) => f.key), model: final.toJSON() }));

console.log(JSON.stringify(results.dataset, null, 1));
console.table({ ...Object.fromEntries(Object.entries(results.crossValidation).map(([k, v]) => ["CV " + k, v])),
  ...Object.fromEntries(Object.entries(results.temporal).map(([k, v]) => ["TEMPORAL " + k, v])) });
console.table(imp.slice(0, 10).map(({ key, family, importance }) => ({ key, family, importance })));
console.log("missed (temporal):", results.missedInTemporal);
console.log("false alarms (CV):", results.falseAlarmsInCV);
