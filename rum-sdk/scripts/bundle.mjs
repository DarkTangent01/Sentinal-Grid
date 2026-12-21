// Script-tag build: dist/sentinel-rum.min.js exposes window.SentinelRUM.initSentinelRUM (docs/RUM_SDK_INTEGRATION.md).
// Uses the esbuild already installed for this package (or, in this repository, the frontend's).
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
let esbuild;
for (const p of ["esbuild", "../../frontend/node_modules/esbuild"]) {
  try { esbuild = require(p); break; } catch { /* next */ }
}
if (!esbuild) throw new Error("esbuild is not installed: run npm ci in rum-sdk/ (or frontend/)");
await esbuild.build({
  entryPoints: [new URL("../src/index.ts", import.meta.url).pathname],
  outfile: new URL("../dist/sentinel-rum.min.js", import.meta.url).pathname,
  bundle: true, minify: true, format: "iife", globalName: "SentinelRUM", target: ["es2019"], legalComments: "none",
});
console.log("dist/sentinel-rum.min.js written");
