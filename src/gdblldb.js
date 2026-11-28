'use strict';
// Offline parser and security/safety auditor for GDB (.gdbinit, gdb.conf) and LLDB (.lldbinit, lldb.cfg) configs.

const SECRET_RE = /(ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|(?:password|passwd|api[_-]?key|secret|token)\s*[:=\s]\s*['"]?[A-Za-z0-9_\-./+]{8,}['"]?)/i;
const SHELL_PIPE_RE = /\b(curl|wget)\b[^|]*\|\s*(sh|bash|zsh|dash|python|perl)\b/i;
const TMP_PATH_RE = /(?:^|[\s'"=,:])(\/(?:var\/)?tmp(?:\/[^\s'"`,;]*)?)/i;
const REMOTE_HOST_RE = /\b(0\.0\.0\.0|(?!(?:127\.0\.0\.1|localhost)\b)(?:\d{1,3}\.){3}\d{1,3}|[a-z0-9.-]+\.[a-z]{2,})(?::\d+)/i;

function detectFormat(fileName, text) {
  const lower = String(fileName || '').toLowerCase();
  if (lower.includes('lldb')) return 'LLDB Init';
  if (lower.includes('gdb')) return 'GDB Init';
  if (/^\s*(settings\s+(?:set|append)|command\s+script\s+import|command\s+alias|platform\s+shell|gdb-remote|process\s+handle)/m.test(text)) {
    return 'LLDB Init';
  }
  return 'GDB Init';
}

function makeRow({ index, line, name, scope, kind, value, badge, raw, attrs, findings }) {
  const errorCount = findings.filter((f) => f.severity === 'error').length;
  const warningCount = findings.filter((f) => f.severity === 'warning').length;
  const risk = errorCount > 0 ? 'error' : warningCount > 0 ? 'warning' : 'ok';
  const security = errorCount > 0
    ? `${errorCount} error${errorCount > 1 ? 's' : ''}${warningCount ? `, ${warningCount} warn` : ''}`
    : warningCount > 0
      ? `${warningCount} warning${warningCount > 1 ? 's' : ''}`
      : 'OK';
  return {
    index,
    line,
    name,
    scope,
    kind,
    value,
    security,
    badge,
    risk,
    errorCount,
    warningCount,
    raw,
    attrs: attrs || {},
    findings,
  };
}

function auditCommon(lineNo, scope, raw, findings) {
  if (SHELL_PIPE_RE.test(raw)) {
    findings.push({
      severity: 'error',
      rule: 'UNSAFE_SHELL_EXEC',
      scope,
      line: lineNo,
      message: 'Executes remote curl/wget piped to a shell inside debugger init; verify local scripts instead.',
    });
  }
  if (SECRET_RE.test(raw)) {
    findings.push({
      severity: 'error',
      rule: 'HARDCODED_ENV_SECRET',
      scope,
      line: lineNo,
      message: 'Contains a hardcoded password, API key or token in debugger init; pass secrets via environment at runtime.',
    });
  }
}

function parseGdb(lines) {
  const rows = [];
  let hasNarrowSafePath = false;
  let pythonAutoLoadRow = null;

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const lineNo = i + 1;
    const findings = [];

    let m;
    if ((m = trimmed.match(/^(?:add-auto-load-safe-path|set\s+auto-load\s+safe-path)\s+(.+)$/i))) {
      const val = m[1].trim();
      const scope = 'gdb.autoload';
      if (/^\/(?:$|:|\s)/.test(val) || val === '/') {
        findings.push({
          severity: 'error',
          rule: 'GDB_AUTOLOAD_SAFE_PATH_ROOT',
          scope,
          line: lineNo,
          message: 'Sets auto-load safe-path to "/", allowing arbitrary scripts in any directory to execute on binary load.',
        });
      } else {
        hasNarrowSafePath = true;
      }
      if (TMP_PATH_RE.test(val)) {
        findings.push({
          severity: 'warning',
          rule: 'TMP_SOURCE_OR_SYMBOL_PATH',
          scope,
          line: lineNo,
          message: 'Adds a world-writable /tmp directory to GDB auto-load safe-path.',
        });
      }
      auditCommon(lineNo, scope, trimmed, findings);
      rows.push(makeRow({
        index: rows.length,
        line: lineNo,
        name: 'auto-load safe-path',
        scope,
        kind: 'policy',
        value: val,
        badge: 'autoload',
        raw,
        attrs: { Directive: 'auto-load safe-path', Path: val },
        findings,
      }));
    } else if ((m = trimmed.match(/^set\s+([^\s]+(?:\s+[^\s]+)?)\s+(.+)$/i))) {
      const opt = m[1].trim();
      const val = m[2].trim();
      const fullOpt = `${opt} ${val}`;
      const isPolicy = /^(?:auto-load|env|environment|debuginfod|substitute-path|disable-randomization|confirm)/i.test(opt);
      const scope = isPolicy ? 'gdb.policy' : 'gdb.setting';

      if (/^auto-load\s+(?:python-scripts|local-gdbinit|scripts-directory)$/i.test(opt) && /^(?:on|1|yes)$/i.test(val)) {
        // Defer warning check until after scan if no narrow safe-path is set
      }
      if (/^disable-randomization$/i.test(opt) && /^(?:on|1|yes)$/i.test(val)) {
        findings.push({
          severity: 'warning',
          rule: 'ASLR_DISABLED_GLOBAL',
          scope,
          line: lineNo,
          message: 'Disables ASLR globally (set disable-randomization on); can mask memory-safety bugs in shared configs.',
        });
      }
      if (/^confirm$/i.test(opt) && /^(?:off|0|no)$/i.test(val)) {
        findings.push({
          severity: 'warning',
          rule: 'GDB_CONFIRM_OFF',
          scope,
          line: lineNo,
          message: 'Disables GDB confirmation prompts (set confirm off) for destructive actions like kill or delete.',
        });
      }
      if (/^debuginfod\s+urls$/i.test(opt) && /\bhttp:\/\//i.test(val)) {
        findings.push({
          severity: 'warning',
          rule: 'INSECURE_HTTP_DEBUGINFOD',
          scope,
          line: lineNo,
          message: 'Fetches debuginfod symbols over plaintext http://; use https:// URLs.',
        });
      }
      if (/^(?:substitute-path|debug-file-directory|sysroot)/i.test(opt) && TMP_PATH_RE.test(fullOpt)) {
        findings.push({
          severity: 'warning',
          rule: 'TMP_SOURCE_OR_SYMBOL_PATH',
          scope,
          line: lineNo,
          message: 'Points source or debug symbol lookup into a world-writable /tmp path.',
        });
      }
      auditCommon(lineNo, scope, trimmed, findings);
      const row = makeRow({
        index: rows.length,
        line: lineNo,
        name: opt,
        scope,
        kind: isPolicy ? 'policy' : 'rule',
        value: val,
        badge: 'set',
        raw,
        attrs: { Directive: 'set', Option: opt, Value: val },
        findings,
      });
      if (/^auto-load\s+(?:python-scripts|local-gdbinit)$/i.test(opt) && /^(?:on|1|yes)$/i.test(val)) {
        pythonAutoLoadRow = row;
      }
      rows.push(row);
    } else if ((m = trimmed.match(/^target\s+(extended-remote|remote)\s+(.+)$/i))) {
      const mode = m[1];
      const addr = m[2].trim();
      const scope = 'gdb.remote';
      if (REMOTE_HOST_RE.test(addr)) {
        findings.push({
          severity: 'error',
          rule: 'CLEARTEXT_REMOTE_TARGET',
          scope,
          line: lineNo,
          message: `Connects GDB RSP to non-loopback target "${addr}" in cleartext; tunnel remote debugging over SSH.`,
        });
      }
      auditCommon(lineNo, scope, trimmed, findings);
      rows.push(makeRow({
        index: rows.length,
        line: lineNo,
        name: `target ${mode}`,
        scope,
        kind: 'policy',
        value: addr,
        badge: 'remote',
        raw,
        attrs: { Mode: mode, Target: addr },
        findings,
      }));
    } else if ((m = trimmed.match(/^(source|shell|python|py)\s+(.+)$/i))) {
      const cmd = m[1].toLowerCase();
      const arg = m[2].trim();
      const scope = 'gdb.script';
      if (cmd === 'source' && /^\.\//.test(arg)) {
        findings.push({
          severity: 'warning',
          rule: 'RELATIVE_SCRIPT_IMPORT',
          scope,
          line: lineNo,
          message: `Sources relative script "${arg}" from current working directory; use an absolute trusted path.`,
        });
      }
      if (cmd === 'source' && TMP_PATH_RE.test(arg)) {
        findings.push({
          severity: 'warning',
          rule: 'TMP_SOURCE_OR_SYMBOL_PATH',
          scope,
          line: lineNo,
          message: 'Sources a GDB script from a world-writable /tmp directory.',
        });
      }
      auditCommon(lineNo, scope, trimmed, findings);
      rows.push(makeRow({
        index: rows.length,
        line: lineNo,
        name: `${cmd} ${arg.split(/\s+/)[0]}`,
        scope,
        kind: 'policy',
        value: arg,
        badge: cmd,
        raw,
        attrs: { Command: cmd, Argument: arg },
        findings,
      }));
    } else if ((m = trimmed.match(/^handle\s+(SIG[A-Z0-9]+)\s+(.+)$/i))) {
      const sig = m[1].toUpperCase();
      const flags = m[2].trim();
      const scope = 'gdb.signal';
      if (/^(SIGSEGV|SIGABRT|SIGBUS|SIGILL|SIGFPE)$/.test(sig) && /\bnostop\b/i.test(flags)) {
        findings.push({
          severity: 'warning',
          rule: 'SIGNAL_CRASH_SUPPRESSED',
          scope,
          line: lineNo,
          message: `Suppresses stopping on fatal signal ${sig} (${flags}), which can hide memory corruption crashes.`,
        });
      }
      rows.push(makeRow({
        index: rows.length,
        line: lineNo,
        name: `handle ${sig}`,
        scope,
        kind: 'rule',
        value: flags,
        badge: 'signal',
        raw,
        attrs: { Signal: sig, Action: flags },
        findings,
      }));
    } else if ((m = trimmed.match(/^(define|directory|break|b|catch)\s+(.+)$/i))) {
      const cmd = m[1].toLowerCase();
      const arg = m[2].trim();
      const scope = 'gdb.command';
      if (cmd === 'directory' && TMP_PATH_RE.test(arg)) {
        findings.push({
          severity: 'warning',
          rule: 'TMP_SOURCE_OR_SYMBOL_PATH',
          scope,
          line: lineNo,
          message: 'Adds /tmp to GDB source search directory.',
        });
      }
      auditCommon(lineNo, scope, trimmed, findings);
      rows.push(makeRow({
        index: rows.length,
        line: lineNo,
        name: `${cmd} ${arg.split(/\s+/)[0]}`,
        scope,
        kind: 'rule',
        value: arg,
        badge: cmd,
        raw,
        attrs: { Command: cmd, Value: arg },
        findings,
      }));
    }
  }

  if (pythonAutoLoadRow && !hasNarrowSafePath) {
    pythonAutoLoadRow.findings.push({
      severity: 'warning',
      rule: 'GDB_AUTOLOAD_PYTHON_ON',
      scope: 'gdb.policy',
      line: pythonAutoLoadRow.line,
      message: 'Enables auto-load python/local-gdbinit without a narrowed add-auto-load-safe-path restriction.',
    });
    pythonAutoLoadRow.warningCount += 1;
    if (pythonAutoLoadRow.risk === 'ok') pythonAutoLoadRow.risk = 'warning';
    pythonAutoLoadRow.security = pythonAutoLoadRow.errorCount > 0
      ? `${pythonAutoLoadRow.errorCount} error, ${pythonAutoLoadRow.warningCount} warn`
      : `${pythonAutoLoadRow.warningCount} warning${pythonAutoLoadRow.warningCount > 1 ? 's' : ''}`;
  }

  return rows;
}

function parseLldb(lines) {
  const rows = [];
  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const lineNo = i + 1;
    const findings = [];

    let m;
    if ((m = trimmed.match(/^settings\s+(set|append|insert-before|insert-after)\s+([^\s]+)\s+(.+)$/i))) {
      const op = m[1].toLowerCase();
      const key = m[2];
      const val = m[3].trim();
      const isPolicy = /load-cwd-lldbinit|env-vars|source-map|disable-aslr|auto-confirm/i.test(key);
      const scope = isPolicy ? 'lldb.policy' : 'lldb.setting';

      if (/^target\.load-cwd-lldbinit$/i.test(key) && /^(?:true|1|yes)$/i.test(val)) {
        findings.push({
          severity: 'error',
          rule: 'LLDB_LOAD_CWD_LLDBINIT',
          scope,
          line: lineNo,
          message: 'Loads .lldbinit from the current working directory automatically, enabling untrusted repository RCE.',
        });
      }
      if (/^target\.disable-aslr$/i.test(key) && /^(?:true|1|yes)$/i.test(val)) {
        findings.push({
          severity: 'warning',
          rule: 'ASLR_DISABLED_GLOBAL',
          scope,
          line: lineNo,
          message: 'Disables ASLR globally (target.disable-aslr true) in shared LLDB init config.',
        });
      }
      if (/^auto-confirm$/i.test(key) && /^(?:true|1|yes)$/i.test(val)) {
        findings.push({
          severity: 'warning',
          rule: 'GDB_CONFIRM_OFF',
          scope,
          line: lineNo,
          message: 'Enables auto-confirm in LLDB, skipping confirmation prompts for destructive commands.',
        });
      }
      if (/source-map|exec-search-paths|debug-file-search-paths/i.test(key) && TMP_PATH_RE.test(val)) {
        findings.push({
          severity: 'warning',
          rule: 'TMP_SOURCE_OR_SYMBOL_PATH',
          scope,
          line: lineNo,
          message: 'Maps LLDB source or symbol search paths into a world-writable /tmp directory.',
        });
      }
      auditCommon(lineNo, scope, trimmed, findings);
      rows.push(makeRow({
        index: rows.length,
        line: lineNo,
        name: key,
        scope,
        kind: isPolicy ? 'policy' : 'rule',
        value: val,
        badge: `settings ${op}`,
        raw,
        attrs: { Operation: op, Setting: key, Value: val },
        findings,
      }));
    } else if ((m = trimmed.match(/^command\s+script\s+import\s+(.+)$/i))) {
      const target = m[1].trim();
      const scope = 'lldb.script';
      if (/^\.\//.test(target)) {
        findings.push({
          severity: 'warning',
          rule: 'RELATIVE_SCRIPT_IMPORT',
          scope,
          line: lineNo,
          message: `Imports relative LLDB Python script "${target}" from cwd; use an absolute trusted path.`,
        });
      }
      if (TMP_PATH_RE.test(target)) {
        findings.push({
          severity: 'warning',
          rule: 'TMP_SOURCE_OR_SYMBOL_PATH',
          scope,
          line: lineNo,
          message: 'Imports an LLDB Python script from a world-writable /tmp directory.',
        });
      }
      auditCommon(lineNo, scope, trimmed, findings);
      rows.push(makeRow({
        index: rows.length,
        line: lineNo,
        name: `script import ${target}`,
        scope,
        kind: 'policy',
        value: target,
        badge: 'python',
        raw,
        attrs: { Directive: 'command script import', Target: target },
        findings,
      }));
    } else if ((m = trimmed.match(/^(?:platform\s+shell|gdb-remote|process\s+connect)\s+(.+)$/i))) {
      const cmd = trimmed.split(/\s+/).slice(0, trimmed.startsWith('gdb-remote') ? 1 : 2).join(' ');
      const arg = m[1].trim();
      const scope = cmd.includes('shell') ? 'lldb.script' : 'lldb.remote';
      if (!cmd.includes('shell') && REMOTE_HOST_RE.test(arg)) {
        findings.push({
          severity: 'error',
          rule: 'CLEARTEXT_REMOTE_TARGET',
          scope,
          line: lineNo,
          message: `Connects LLDB to non-loopback target "${arg}" over cleartext GDB RSP; tunnel over SSH.`,
        });
      }
      auditCommon(lineNo, scope, trimmed, findings);
      rows.push(makeRow({
        index: rows.length,
        line: lineNo,
        name: cmd,
        scope,
        kind: 'policy',
        value: arg,
        badge: cmd.includes('shell') ? 'shell' : 'remote',
        raw,
        attrs: { Command: cmd, Argument: arg },
        findings,
      }));
    } else if ((m = trimmed.match(/^process\s+handle\s+(SIG[A-Z0-9]+)\s+(.+)$/i))) {
      const sig = m[1].toUpperCase();
      const flags = m[2].trim();
      const scope = 'lldb.signal';
      if (/^(SIGSEGV|SIGABRT|SIGBUS|SIGILL|SIGFPE)$/.test(sig) && /-s\s+false/i.test(flags)) {
        findings.push({
          severity: 'warning',
          rule: 'SIGNAL_CRASH_SUPPRESSED',
          scope,
          line: lineNo,
          message: `Suppresses stopping on fatal signal ${sig} (${flags}), hiding crash sites.`,
        });
      }
      rows.push(makeRow({
        index: rows.length,
        line: lineNo,
        name: `process handle ${sig}`,
        scope,
        kind: 'rule',
        value: flags,
        badge: 'signal',
        raw,
        attrs: { Signal: sig, Flags: flags },
        findings,
      }));
    } else if ((m = trimmed.match(/^(command\s+(?:alias|regex)|type\s+summary\s+add|breakpoint\s+set)\s+(.+)$/i))) {
      const cmd = m[1];
      const arg = m[2].trim();
      const scope = 'lldb.command';
      auditCommon(lineNo, scope, trimmed, findings);
      rows.push(makeRow({
        index: rows.length,
        line: lineNo,
        name: `${cmd} ${arg.split(/\s+/)[0]}`,
        scope,
        kind: 'rule',
        value: arg,
        badge: cmd.split(/\s+/)[0],
        raw,
        attrs: { Command: cmd, Definition: arg },
        findings,
      }));
    }
  }
  return rows;
}

function parseGdbLldbConfig(buf, fileName = '.gdbinit') {
  const text = Buffer.isBuffer(buf) ? buf.toString('utf8') : String(buf || '');
  const lines = text.split(/\r?\n/);
  const format = detectFormat(fileName, text);
  const rows = format === 'LLDB Init' ? parseLldb(lines) : parseGdb(lines);

  const rules = rows.filter((r) => r.kind === 'rule');
  const policies = rows.filter((r) => r.kind === 'policy');
  const findings = [];
  for (const r of rows) {
    for (const f of r.findings) findings.push(f);
  }
  const findingErrors = findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = findings.filter((f) => f.severity === 'warning').length;

  return {
    meta: { format, fileName },
    totalLines: lines.length,
    rows,
    rules,
    policies,
    findings,
    stats: {
      rowCount: rows.length,
      ruleCount: rules.length,
      policyCount: policies.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function buildAuditMarkdown(entries) {
  const lines = ['# GDB & LLDB Config Security Audit', ''];
  let totalErrors = 0;
  let totalWarnings = 0;
  for (const e of entries) {
    totalErrors += e.parsed.stats.findingErrors;
    totalWarnings += e.parsed.stats.findingWarnings;
  }
  lines.push(`- **Files audited:** ${entries.length}`);
  lines.push(`- **Errors:** ${totalErrors}`);
  lines.push(`- **Warnings:** ${totalWarnings}`);
  lines.push('');

  for (const e of entries) {
    const p = e.parsed;
    lines.push(`## ${e.fileName} (${p.meta.format})`);
    lines.push('');
    lines.push(`- Entries: ${p.stats.rowCount} (${p.stats.ruleCount} settings/commands, ${p.stats.policyCount} auto-load/remote/script policies)`);
    lines.push(`- Findings: ${p.stats.findingErrors} errors, ${p.stats.findingWarnings} warnings`);
    lines.push('');
    if (p.findings.length) {
      lines.push('| Severity | Rule | Scope | Line | Message |');
      lines.push('| --- | --- | --- | ---: | --- |');
      for (const f of p.findings) {
        lines.push(`| ${f.severity.toUpperCase()} | \`${f.rule}\` | ${f.scope} | ${f.line} | ${f.message.replace(/\|/g, '\\|')} |`);
      }
      lines.push('');
    } else {
      lines.push('No security or safety findings detected.');
      lines.push('');
    }
  }
  return lines.join('\n');
}

function buildDiffMarkdown(leftName, leftParsed, rightName, rightParsed) {
  const leftMap = new Map(leftParsed.rows.map((r) => [`${r.scope}:${r.name}`, r]));
  const rightMap = new Map(rightParsed.rows.map((r) => [`${r.scope}:${r.name}`, r]));
  const keys = Array.from(new Set([...leftMap.keys(), ...rightMap.keys()])).sort();
  const lines = [
    `# GDB & LLDB Config Diff: ${leftName} vs ${rightName}`,
    '',
    `- **Baseline:** ${leftName} (${leftParsed.stats.rowCount} entries, ${leftParsed.stats.findingErrors} errors, ${leftParsed.stats.findingWarnings} warnings)`,
    `- **Comparison:** ${rightName} (${rightParsed.stats.rowCount} entries, ${rightParsed.stats.findingErrors} errors, ${rightParsed.stats.findingWarnings} warnings)`,
    '',
    '| Status | Key | Baseline | Comparison |',
    '| --- | --- | --- | --- |',
  ];
  let changes = 0;
  for (const k of keys) {
    const l = leftMap.get(k);
    const r = rightMap.get(k);
    if (l && !r) {
      changes += 1;
      lines.push(`| REMOVED | \`${k}\` | ${l.value.replace(/\|/g, '\\|')} | — |`);
    } else if (!l && r) {
      changes += 1;
      lines.push(`| ADDED | \`${k}\` | — | ${r.value.replace(/\|/g, '\\|')} |`);
    } else if (l && r && l.value !== r.value) {
      changes += 1;
      lines.push(`| CHANGED | \`${k}\` | ${l.value.replace(/\|/g, '\\|')} | ${r.value.replace(/\|/g, '\\|')} |`);
    }
  }
  if (!changes) lines.push('| SAME | (no value differences) | — | — |');
  lines.push('');
  return lines.join('\n');
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildInventoryCsv(parsed) {
  const header = ['line', 'scope', 'kind', 'badge', 'name', 'value', 'risk', 'security'];
  const out = [header.join(',')];
  for (const r of parsed.rows) {
    out.push([r.line, r.scope, r.kind, r.badge, r.name, r.value, r.risk, r.security].map(csvCell).join(','));
  }
  return out.join('\n') + '\n';
}

function buildInventoryMarkdown(parsed, fileName) {
  const lines = [
    `# GDB & LLDB Config Inventory: ${fileName}`,
    '',
    `- **Format:** ${parsed.meta.format}`,
    `- **Entries:** ${parsed.stats.rowCount}`,
    `- **Findings:** ${parsed.stats.findingErrors} errors, ${parsed.stats.findingWarnings} warnings`,
    '',
    '| Line | Scope | Badge | Entry | Value | Security |',
    '| ---: | --- | --- | --- | --- | --- |',
  ];
  for (const r of parsed.rows) {
    lines.push(`| ${r.line} | ${r.scope} | ${r.badge} | \`${r.name.replace(/\|/g, '\\|')}\` | ${r.value.replace(/\|/g, '\\|')} | ${r.security} |`);
  }
  lines.push('');
  return lines.join('\n');
}

module.exports = {
  parseGdbLldbConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
  detectFormat,
};
