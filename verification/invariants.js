function identity(record) {
  if (!record.flow) return null;
  const { flow } = record;
  return [record.contract, flow.from, flow.to, flow.protocol, flow.port].join('/');
}

export function lostCoverage(baseline, observed) {
  const scope = new Set(observed.findings.map(identity).filter(Boolean));
  const vanished = [];
  for (const entry of baseline.findings) {
    const key = identity(entry);
    if (key && !scope.has(key)) {
      vanished.push({
        contract: entry.contract,
        kind: entry.kind,
        flow: entry.flow,
        pass: false,
        outcome: 'coverage_lost',
        forward: null,
        reverse: null
      });
    }
  }
  return vanished;
}
