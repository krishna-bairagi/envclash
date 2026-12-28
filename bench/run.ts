import { ENVCLASH_PRESETS, auditEnvClash } from "@envclash/core";

const N = 100;
const sample = ENVCLASH_PRESETS[0]!.content;
const t0 = performance.now();
for (let i = 0; i < N; i++) {
  await auditEnvClash(sample);
}
const avgMs = (performance.now() - t0) / N;

const bigEnv =
  Array.from({ length: 1000 }, (_, i) => `APP_KEY_${i}=value_${i}`).join("\n") +
  '\nAPI_TOKEN="quoted_secret"\n';
const t1 = performance.now();
const bigRep = await auditEnvClash(bigEnv);
const bigMs = performance.now() - t1;

console.log(
  JSON.stringify({
    preset0AvgMs: Number(avgMs.toFixed(3)),
    thousandKeyEnvMs: Number(bigMs.toFixed(3)),
    thousandKeyClashes: bigRep.clashesCount,
  }),
);
