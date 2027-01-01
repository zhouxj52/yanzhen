'use strict';

// Build-only compatibility for older bundlers which start os.cpus().length
// workers even when the container is scheduled on only two CPUs. Never add
// CPUs. Do not change process counts requested explicitly by the application.
const os = require('os');
const cpus = os.cpus;
const budget = typeof os.availableParallelism === 'function'
  ? Math.min(2, os.availableParallelism()) : 2;
if (cpus().length > budget) {
  os.cpus = () => cpus().slice(0, budget);
  const { syncBuiltinESMExports } = require('module');
  if (syncBuiltinESMExports) syncBuiltinESMExports();
}
