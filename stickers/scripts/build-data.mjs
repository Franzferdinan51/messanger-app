#!/usr/bin/env node
// build-data.mjs — zero-dependency: reads packs.json, verifies referenced files,
// writes preview-data.js for the gallery page.
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
let manifest;
try {
  manifest = JSON.parse(readFileSync(join(root, "packs.json"), "utf8"));
} catch (err) {
  console.error("build-data: cannot read packs.json: " + err.message);
  process.exit(1);
}

const missing = [];
let count = 0;
for (const pack of manifest.packs || []) {
  for (const sticker of pack.stickers || []) {
    count += 1;
    if (!existsSync(join(root, sticker.file))) {
      missing.push(pack.id + "/" + sticker.id + " -> " + sticker.file);
    }
  }
}
if (missing.length > 0) {
  console.error("build-data: missing files:\n" + missing.join("\n"));
  process.exit(1);
}

const out = "window.QUACK_STICKERS = " + JSON.stringify(manifest) + ";\n";
writeFileSync(join(root, "preview-data.js"), out);
console.log("build-data: OK — " + manifest.packs.length + " packs, " + count + " stickers, wrote preview-data.js");
