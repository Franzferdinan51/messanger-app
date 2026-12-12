#!/usr/bin/env node
// validate.mjs — zero-dependency validator for the QuackSecure sticker packs.
// Exit 0 + summary on success; exit 1 + failure list otherwise.
import { readFileSync, existsSync, readdirSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url))); // stickers/ itself
const failures = [];
const fail = (msg) => failures.push(msg);
const SVG_NS = 'xmlns="http://www.w3.org/2000/svg"'; // namespace decl is not a network reference

function walk(dir, acc = []) {
  if (!existsSync(dir)) return acc;
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p, acc);
    else acc.push(p);
  }
  return acc;
}

// --- 1. manifest parses ---
let manifest = null;
try {
  manifest = JSON.parse(readFileSync(join(root, "packs.json"), "utf8"));
} catch (err) {
  fail("packs.json: invalid JSON: " + err.message);
}

const counts = { cute: { svg: 0, lottie: 0 }, flirty: { svg: 0, lottie: 0 }, animated: { svg: 0, lottie: 0 } };
let fallbackSeen = false;

if (manifest) {
  if (manifest.version !== 1) fail('packs.json: "version" must be 1');
  const packs = manifest.packs || [];
  for (const need of ["cute", "flirty", "animated"]) {
    if (!packs.some((p) => p.id === need)) fail('packs.json: missing pack "' + need + '"');
  }
  for (const pack of packs) {
    for (const sticker of pack.stickers || []) {
      const where = pack.id + "/" + (sticker.id || "?");
      if (!sticker.file) { fail("manifest " + where + ": missing file path"); continue; }
      if (!existsSync(join(root, sticker.file))) fail("manifest " + where + ": file does not exist (" + sticker.file + ")");
      if (counts[pack.id]) counts[pack.id][sticker.type] = (counts[pack.id][sticker.type] || 0) + 1;
      if (pack.id === "animated" && sticker.type === "svg" && (sticker.tags || []).includes("fallback")) fallbackSeen = true;
    }
  }
}

// --- 2. every .json lottie parses and has required structure ---
const lottieFiles = walk(join(root, "packs")).filter((p) => p.endsWith(".json"));
let lottieOk = 0;
for (const file of lottieFiles) {
  const rel = file.slice(root.length + 1);
  let data;
  try {
    data = JSON.parse(readFileSync(file, "utf8"));
  } catch (err) {
    fail(rel + ": invalid JSON: " + err.message);
    continue;
  }
  lottieOk += 1;
  for (const key of ["v", "fr", "ip", "op", "w", "h", "layers"]) {
    if (!(key in data)) fail(rel + ': missing top-level key "' + key + '"');
  }
  if (!Array.isArray(data.layers) || data.layers.length === 0) {
    fail(rel + ": layers must be a non-empty array");
    continue;
  }
  data.layers.forEach((layer, li) => {
    const where = rel + " layers[" + li + "]";
    for (const key of ["ty", "ks", "shapes"]) {
      if (!(key in layer)) fail(where + ': missing "' + key + '"');
    }
    if (layer.ks && typeof layer.ks === "object") {
      for (const [prop, val] of Object.entries(layer.ks)) {
        if (val && Array.isArray(val.k)) {
          val.k.forEach((k, ki) => {
            if (k !== null && typeof k === "object") {
              if (!("t" in k)) fail(where + "." + prop + ".k[" + ki + ']: keyframe missing "t"');
              if (!("s" in k)) fail(where + "." + prop + ".k[" + ki + ']: keyframe missing "s"');
            }
          });
        }
      }
    }
  });
}

// --- 3. every .svg is well-formed and self-contained ---
const svgFiles = walk(join(root, "packs")).filter((p) => p.endsWith(".svg"));
for (const file of svgFiles) {
  const rel = file.slice(root.length + 1);
  const content = readFileSync(file, "utf8");
  if (!content.includes("<svg") || !content.includes("</svg>")) {
    fail(rel + ": must contain <svg and </svg>");
  }
  const stripped = content.split(SVG_NS).join("");
  if (stripped.includes("http://") || stripped.includes("https://")) {
    fail(rel + ": contains external http(s) reference");
  }
}

// --- 4. counts ---
if (counts.cute.svg < 10) fail("cute pack: expected >= 10 stickers, found " + counts.cute.svg);
if (counts.flirty.svg < 10) fail("flirty pack: expected >= 10 stickers, found " + counts.flirty.svg);
if (counts.animated.lottie < 8) fail("animated pack: expected >= 8 lottie stickers, found " + counts.animated.lottie);
if (lottieFiles.length < 8) fail("animated pack: expected >= 8 .json lottie files on disk, found " + lottieFiles.length);
if (!fallbackSeen) fail('animated pack: SMIL fallback must be listed with type "svg" and tag "fallback"');

// --- report ---
if (failures.length > 0) {
  console.error("VALIDATION FAILED (" + failures.length + "):");
  for (const f of failures) console.error("  - " + f);
  process.exit(1);
}
console.log(
  "OK: packs.json valid | cute=" + counts.cute.svg + " svg, flirty=" + counts.flirty.svg +
  " svg, animated=" + counts.animated.lottie + " lottie + " + counts.animated.svg +
  " svg fallback | " + lottieOk + " lottie JSON parsed | " + svgFiles.length +
  " svg checked (self-contained, no external refs)"
);
process.exit(0);
