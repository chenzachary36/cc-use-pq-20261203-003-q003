export function summary(report) {
  const byContract = new Map();
  const byDevice = new Map();
  for (const entry of report.findings) {
    if (!byContract.has(entry.contract)) {
      byContract.set(entry.contract, {
        id: entry.contract, kind: entry.kind, checked: 0, failed: 0, outcomes: {}
      });
    }
    const result = byContract.get(entry.contract);
    result.checked += 1;
    if (!entry.pass) result.failed += 1;
    result.outcomes[entry.outcome] = (result.outcomes[entry.outcome] ?? 0) + 1;
    const obstruction = !entry.pass && (entry.reverse ?? entry.forward);
    if (obstruction?.at) {
      const locations = byDevice.get(obstruction.at) ?? [];
      const direction = entry.reverse ? 'return' : 'forward';
      locations.push({ contract: entry.contract, direction, condition: obstruction.result, flow: entry.flow });
      byDevice.set(obstruction.at, locations);
    }
  }
  return {
    contracts: [...byContract.values()],
    responsibleBoundaries: [...byDevice.entries()].map(([device, findings]) => ({ device, findings }))
  };
}
