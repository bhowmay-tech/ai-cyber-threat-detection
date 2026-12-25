export const SAMPLE_LOGS = `192.168.1.12 GET /index.html 200
203.0.113.45 POST /login 401
203.0.113.45 POST /login 401
203.0.113.45 POST /login 401
203.0.113.45 POST /login 401
198.51.100.9 GET /search?q=1' UNION SELECT password FROM users-- 400
198.51.100.9 GET /profile?name=<script>alert(1)</script> 400
45.83.22.11 GET /files?path=../../etc/passwd 403
192.168.1.19 GET /assets/logo.png 200`;
const SIGS = [
  { name: 'SQL Injection', severity: 'Critical', score: 92, re: /(union\s+select|'\s*or\s*1=1|--|;\s*drop\s+)/i, action: 'Block source IP & enforce parameterized SQL queries.' },
  { name: 'XSS Attempt', severity: 'High', score: 78, re: /(<script|javascript:|onerror=|onload=)/i, action: 'Enable strict CSP headers & sanitize reflected inputs.' },
  { name: 'Path Traversal', severity: 'High', score: 82, re: /(\.\.\/|\.\.\\|\/etc\/passwd)/i, action: 'Canonicalize file paths & restrict root directory access.' },
];
export function analyzeLogs(raw) {
  const lines = String(raw || '').trim().split(/\r?\n/).filter(Boolean);
  if (!lines.length) throw new Error('Provide at least one log line');
  const failsByIp = {};
  const alerts = [];
  for (const line of lines) {
    const ip = line.match(/^(\d+\.\d+\.\d+\.\d+)/)?.[1] || 'unknown';
    if (/\b(401|403)\b/.test(line) && /login|auth/i.test(line)) failsByIp[ip] = (failsByIp[ip] || 0) + 1;
    for (const sig of SIGS) if (sig.re.test(line)) alerts.push({ ip, type: sig.name, severity: sig.severity, score: sig.score, evidence: line, action: sig.action });
  }
  for (const [ip, count] of Object.entries(failsByIp)) {
    if (count >= 3) alerts.push({ ip, type: 'Brute-Force Burst', severity: 'High', score: Math.min(95, 62 + count * 7), evidence: `${count} failed login attempts from ${ip}`, action: 'Rate-limit IP, trigger MFA, and add temporary lockout.' });
  }
  alerts.sort((a, b) => b.score - a.score);
  const maxScore = alerts[0]?.score || 0;
  return { totalEvents: lines.length, alertCount: alerts.length, riskPosture: maxScore >= 85 ? 'CRITICAL' : maxScore >= 70 ? 'HIGH' : maxScore > 0 ? 'MEDIUM' : 'CLEAN', alerts };
}