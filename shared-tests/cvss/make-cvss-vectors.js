// Makes cvss-v4-vectors.txt: 40,000 CVSS v4.0 vectors with the scores of the official calculator.
// Usage: node make-cvss-vectors.js FOLDER > cvss-v4-vectors.txt
// FOLDER holds cvss_score.js, cvss_lookup.js, max_composed.js, max_severity.js, and metrics.js from
// https://github.com/FIRSTdotorg/cvss-v4-calculator at commit c5b0d409ae9f57c44264c6ce5f27d89298e1d32a.
// The same files always give the same output.
"use strict";
const fs = require("fs"), path = require("path"), vm = require("vm");
const box = vm.createContext(Object.create(null)); // the official code gets no access to files or the network
for (const name of ["metrics", "cvss_lookup", "max_composed", "max_severity", "cvss_score"])
  vm.runInContext(fs.readFileSync(path.join(process.argv[2], name + ".js"), "utf8"), box, { filename: name });
const order = JSON.parse(vm.runInContext("JSON.stringify(expectedMetricOrder)", box));
const names = Object.keys(order), base = names.slice(0, 11);
const cells = JSON.parse(vm.runInContext("JSON.stringify(Object.keys(cvssLookup_global))", box));
let state = 20261228; // mulberry32, a small random number generator with a fixed start
const random = () => {
  state = (state + 0x6d2b79f5) | 0;
  let t = Math.imul(state ^ (state >>> 15), 1 | state);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
};
// A power other than 1 makes the first or the last values of each list more likely.
const pick = (list, power = 1) => list[Math.floor(random() ** power * list.length)];
const seen = new Set(), lines = [], perCell = new Map(cells.map((cell) => [cell, 0]));
const groups = [["AV", "PR", "UI"], ["AC", "AT"], ["VC", "VI", "VA"], ["SC", "SI", "SA"], ["E"], ["CR", "IR", "AR"]];
function add(kind, limit, mixed) {
  // With mixed, each group of metrics leans to one end of its lists, so that rare cells come up too.
  const lean = new Map(groups.flatMap((group) => {
    const power = mixed ? pick([0.2, 1, 5]) : 1;
    return group.map((name) => [name, power]);
  }));
  const used = kind === "base" ? base
    : kind === "score" ? names.slice(0, 15) // with E, CR, IR, and AR
    : kind === "all" ? names : names.slice(0, 26);
  const selected = Object.fromEntries(names.map((name) => [name, "X"]));
  for (const name of used) selected[name] = pick(order[name], lean.get(name.replace(/^M/, "")));
  const text = "CVSS:4.0/" + names.filter((name) => selected[name] !== "X").map((name) => name + ":" + selected[name]).join("/");
  if (seen.has(text)) return;
  const cell = box.macroVector(selected);
  if (perCell.get(cell) >= limit) return;
  const value = box.cvss_score(selected, box.cvssLookup_global, box.maxSeverity, cell);
  seen.add(text);
  perCell.set(cell, perCell.get(cell) + 1);
  lines.push(text + " " + cell + " " + value.toFixed(1));
}
// First up to 20, and at least 10, for each of the 270 cells of the score table, then a mix of the metric groups.
for (let i = 0; i < 400000 && lines.length < 20 * cells.length; i++)
  add(i % 2 ? "score" : "modified", 20, true);
const kinds = ["base", "score", "modified", "all"];
for (let i = 0; lines.length < 40000; i++) add(kinds[i % 4], Infinity);
if ([...perCell.values()].some((n) => n < 10)) throw new Error("fewer than 10 vectors: " + [...perCell].filter(([, n]) => n < 10).join(" "));
process.stdout.write(lines.join("\n") + "\n");
