// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// See scripts/teaching/PROBES-LICENSE.
import { simulateXml } from "./evaluate";

type Run = ReturnType<typeof simulateXml>;

function comparable(s: Run) {
  return s.schema === "opl-teaching/1" && s.officialRuntime === false && s.gradeAllowed === false &&
    s.clock.stable && !s.clock.truncated && !s.imported.rejected.nat && !s.imported.missing.length &&
    s.services && !s.services.limited && s.services.nat.routers === 1 && !s.services.nat.skipped.length;
}

/** Same saved project, same seed, one disabled overload rule. Compare only
 * paired outbound requests, never generalize to inbound port forwarding. */
export function patExperiment(xml: string, baseline: Run) {
  if (baseline.profile !== "saved" || !comparable(baseline)) return;
  const before = baseline.services!.nat.probes.filter(
    x => x.traversed && x.reply && x.translated && x.status === "translated_reply",
  );
  if (!before.length || before.length > 12 || before.some(x => x.device !== before[0].device)) return;
  const device = before[0].device;
  const deadline = Date.now() + 2450;
  let trial: Run;
  try {
    trial = simulateXml(xml, false, false, { device, deadline });
  } catch {
    return;
  }
  if (Date.now() >= deadline || trial.profile !== "without-pat" || !comparable(trial) ||
      trial.source.devices !== baseline.source.devices || trial.source.links !== baseline.source.links ||
      JSON.stringify(trial.routes) !== JSON.stringify(baseline.routes)) return;
  const samples = before.flatMap(x => {
    const y = trial.services!.nat.probes.find(p =>
      p.device === device && p.source === x.source && p.target === x.target && p.protocol === x.protocol &&
      p.from === x.from && p.to === x.to && p.attempt === x.attempt);
    if (!y || !y.traversed || y.translated || y.global || y.before || y.after ||
        (y.status !== "unverified" && y.status !== "reply_only")) return [];
    // Do not interpret an interrupted or incomplete echo as loss of service.
    if (!y.reply && y.protocol === "icmp" && (y.echoes.length !== 5 || !y.echoes.at(-1)?.complete)) return [];
    return [{ source: x.source, target: x.target, protocol: x.protocol, reply: y.reply }];
  });
  return samples.length ? { device, samples } : undefined;
}
