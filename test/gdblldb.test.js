'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parseGdbLldbConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
} = require('../src/gdblldb');
const { GdbLldbViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

describe('GDB & LLDB Config Auditor parser and rules', () => {
  it('parses sample .gdbinit and detects root safe-path, cleartext remote, http debuginfod, secret, ASLR, signal, and shell pipe', () => {
    const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', '.gdbinit'));
    const parsed = parseGdbLldbConfig(buf, '.gdbinit');
    assert.equal(parsed.meta.format, 'GDB Init');
    assert.ok(parsed.stats.rowCount >= 12);
    const rules = new Set(parsed.findings.map((f) => f.rule));
    assert.ok(rules.has('GDB_AUTOLOAD_SAFE_PATH_ROOT'));
    assert.ok(rules.has('GDB_AUTOLOAD_PYTHON_ON'));
    assert.ok(rules.has('CLEARTEXT_REMOTE_TARGET'));
    assert.ok(rules.has('INSECURE_HTTP_DEBUGINFOD'));
    assert.ok(rules.has('HARDCODED_ENV_SECRET'));
    assert.ok(rules.has('ASLR_DISABLED_GLOBAL'));
    assert.ok(rules.has('GDB_CONFIRM_OFF'));
    assert.ok(rules.has('SIGNAL_CRASH_SUPPRESSED'));
    assert.ok(rules.has('RELATIVE_SCRIPT_IMPORT'));
    assert.ok(rules.has('TMP_SOURCE_OR_SYMBOL_PATH'));
    assert.ok(rules.has('UNSAFE_SHELL_EXEC'));
  });

  it('allows loopback remote targets and narrowed safe-path without errors', () => {
    const parsed = parseGdbLldbConfig(
      'add-auto-load-safe-path /opt/trusted-gdb\nset auto-load python-scripts on\ntarget extended-remote 127.0.0.1:3333\n',
      '.gdbinit',
    );
    assert.equal(parsed.stats.findingErrors, 0);
    assert.equal(parsed.findings.filter((f) => f.rule === 'GDB_AUTOLOAD_PYTHON_ON').length, 0);
  });

  it('parses sample .lldbinit and detects load-cwd-lldbinit, cleartext gdb-remote, ASLR, secret, relative import, and shell pipe', () => {
    const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', '.lldbinit'));
    const parsed = parseGdbLldbConfig(buf, '.lldbinit');
    assert.equal(parsed.meta.format, 'LLDB Init');
    const rules = new Set(parsed.findings.map((f) => f.rule));
    assert.ok(rules.has('LLDB_LOAD_CWD_LLDBINIT'));
    assert.ok(rules.has('CLEARTEXT_REMOTE_TARGET'));
    assert.ok(rules.has('ASLR_DISABLED_GLOBAL'));
    assert.ok(rules.has('GDB_CONFIRM_OFF'));
    assert.ok(rules.has('TMP_SOURCE_OR_SYMBOL_PATH'));
    assert.ok(rules.has('HARDCODED_ENV_SECRET'));
    assert.ok(rules.has('RELATIVE_SCRIPT_IMPORT'));
    assert.ok(rules.has('SIGNAL_CRASH_SUPPRESSED'));
    assert.ok(rules.has('UNSAFE_SHELL_EXEC'));
  });

  it('supports view model filtering, pagination, and detail lookup', () => {
    const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', '.gdbinit'));
    const parsed = parseGdbLldbConfig(buf, '.gdbinit');
    const vm = new GdbLldbViewModel(parsed, '.gdbinit', buf.length);
    assert.equal(vm.totalCount(), parsed.rows.length);
    const findingCount = vm.setFilter({ kind: 'findings' });
    assert.ok(findingCount > 0 && findingCount <= vm.totalCount());
    const d = vm.detail(0);
    assert.ok(d && typeof d.raw === 'string');
  });

  it('builds Markdown audit, diff, and CSV inventory reports', () => {
    const p1 = parseGdbLldbConfig('set pagination off\nset auto-load safe-path /\n', '.gdbinit');
    const p2 = parseGdbLldbConfig('set pagination off\nset print pretty on\n', '.gdbinit');
    const audit = buildAuditMarkdown([{ fileName: '.gdbinit', parsed: p1 }]);
    assert.ok(audit.includes('GDB_AUTOLOAD_SAFE_PATH_ROOT'));
    const diff = buildDiffMarkdown('a/.gdbinit', p1, 'b/.gdbinit', p2);
    assert.ok(diff.includes('ADDED') && diff.includes('REMOVED'));
    const csv = buildInventoryCsv(p1);
    assert.ok(csv.startsWith('line,scope,kind,badge,name,value,risk,security'));
    const invMd = buildInventoryMarkdown(p1, '.gdbinit');
    assert.ok(invMd.includes('# GDB & LLDB Config Inventory'));
  });

  it('generates strict nonce-based CSP HTML', () => {
    const policy = csp('vscode-webview://x', 'xyz789');
    assert.ok(policy.includes("default-src 'none'"));
    assert.ok(policy.includes("'nonce-xyz789'"));
    const html = editorHtml({ cspSource: 'vscode-webview://x', script: 's.js', styleUri: 's.css', title: '.gdbinit', nonce: 'xyz789' });
    assert.ok(html.includes('Content-Security-Policy'));
    assert.ok(html.includes('nonce="xyz789"'));
  });
});
