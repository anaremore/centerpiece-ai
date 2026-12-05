import { constants, gzipSync } from "node:zlib";

/** The most the first paint may download, gzipped: entry JS plus its CSS. */
export const CORE_BUDGET_BYTES = 120 * 1024;

/** The parts of a Rollup output chunk or asset the budget reads. */
export type BundleItem =
  | {
      type: "chunk";
      fileName: string;
      code: string;
      isEntry: boolean;
      /** Chunks loaded statically by this one, so before first paint too. */
      imports?: readonly string[];
      viteMetadata?: { importedCss: ReadonlySet<string> };
    }
  | { type: "asset"; fileName: string; source: string | Uint8Array };

export interface BudgetReport {
  files: { fileName: string; gzipBytes: number }[];
  totalGzipBytes: number;
  limitBytes: number;
}

/**
 * The files a cold load fetches before the app can render: every entry chunk, the chunks those
 * import statically, and the CSS any of them pulls in. Lazy `import()` chunks are left out.
 */
export function coreFiles(bundle: Readonly<Record<string, BundleItem>>): string[] {
  const core = new Set<string>();
  const visit = (fileName: string) => {
    const item = bundle[fileName];
    if (!item || core.has(fileName)) return;
    core.add(fileName);
    if (item.type !== "chunk") return;
    for (const css of item.viteMetadata?.importedCss ?? []) visit(css);
    for (const imported of item.imports ?? []) visit(imported);
  };
  for (const item of Object.values(bundle)) {
    if (item.type === "chunk" && item.isEntry) visit(item.fileName);
  }
  return [...core].sort();
}

/** Gzip size at best compression, as a static host or CDN serves pre-compressed files. */
export function gzipBytes(contents: string | Uint8Array): number {
  return gzipSync(contents, { level: constants.Z_BEST_COMPRESSION }).byteLength;
}

/**
 * Measures the core files' gzip total and throws when it is over `limitBytes`, naming each file
 * so the regression is easy to find.
 */
export function checkBundleBudget(
  bundle: Readonly<Record<string, BundleItem>>,
  limitBytes: number = CORE_BUDGET_BYTES,
): BudgetReport {
  const files = coreFiles(bundle).map((fileName) => {
    const item = bundle[fileName]!;
    return { fileName, gzipBytes: gzipBytes(item.type === "chunk" ? item.code : item.source) };
  });
  if (!files.some((file) => file.fileName.endsWith(".js"))) {
    throw new Error("Core bundle budget: the build has no entry chunk to measure.");
  }
  const totalGzipBytes = files.reduce((sum, file) => sum + file.gzipBytes, 0);
  const report = { files, totalGzipBytes, limitBytes };
  if (totalGzipBytes > limitBytes) {
    throw new Error(
      `Core bundle budget exceeded: ${formatReport(report)}. ` +
        "Lazy-load the new code with import(), or drop a dependency.",
    );
  }
  return report;
}

const kib = (bytes: number) => `${(bytes / 1024).toFixed(2)} KiB`;

export function formatReport({ files, totalGzipBytes, limitBytes }: BudgetReport): string {
  const parts = files.map((file) => `${file.fileName} ${kib(file.gzipBytes)}`).join(" + ");
  return `${parts} = ${kib(totalGzipBytes)} gzip (${totalGzipBytes} bytes) of ${kib(limitBytes)} (${limitBytes} bytes)`;
}
