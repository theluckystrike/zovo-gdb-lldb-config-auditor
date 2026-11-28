'use strict';
module.exports = {
  prefix: 'zovoGdbLldb',
  triesKey: 'zovoGdbLldb.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditGdbLldb', title: 'Audit GDB & LLDB config', command: 'zovoGdbLldb.auditGdbLldb' },
    { id: 'diffGdbLldb', title: 'Compare two GDB/LLDB configs', command: 'zovoGdbLldb.diffGdbLldb' },
    { id: 'exportGdbLldbInventory', title: 'Export GDB & LLDB config report', command: 'zovoGdbLldb.exportGdbLldbInventory' },
  ],
};
