/// <reference types="node" />
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { generateFrontmanSource } from "./codegen.ts";

function main(): void {
  const args = process.argv.slice(2);
  let manifestPath = "";
  let outPath = "";
  let sdkImportPath = "../typescript/index.ts";

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "-o" || a === "--out") {
      outPath = args[++i] ?? "";
    } else if (a === "--sdk-import") {
      sdkImportPath = args[++i] ?? sdkImportPath;
    } else if (!manifestPath) {
      manifestPath = a;
    }
  }

  if (!manifestPath) {
    console.error("usage: frontman-gen <public.manifest.json> [-o <out.ts>] [--sdk-import <path>]");
    process.exit(2);
  }

  const raw = JSON.parse(readFileSync(resolve(manifestPath), "utf8"));
  const tsSource = generateFrontmanSource(raw, { sdkImportPath });
  if (outPath) {
    writeFileSync(resolve(outPath), tsSource, "utf8");
  } else {
    process.stdout.write(tsSource);
  }
}

main();
