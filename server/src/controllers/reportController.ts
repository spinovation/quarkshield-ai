import { Request, Response } from 'express';
import PDFDocument from 'pdfkit';
import { Document, Packer, Paragraph, HeadingLevel, Table, TableRow, TableCell, TextRun, WidthType, AlignmentType } from 'docx';
import pool from '../config/db';
import { isSuperRole, superNeedsGrant, denySupportAccess } from '../middleware/auth';
import { sendSupportEmail } from './adminController';
import { buildRoadmapReport, generateNarrative, RoadmapReport, Priority } from '../lib/roadmapReport';
import { GRADE_BANDS } from '../lib/postureScore';

/** Human-readable "A+ 0–14 · A 15–24 · …" band legend for the grade methodology. */
const gradeBandLegend = (): string => {
  let lo = 0;
  return GRADE_BANDS.map(b => {
    const hi = b.max === Infinity ? 100 : b.max - 1;
    const range = b.max === Infinity ? `${lo}+` : `${lo}–${hi}`;
    lo = b.max === Infinity ? lo : b.max;
    return `${b.grade} ${range}`;
  }).join('  ·  ');
};

/**
 * Executive PQC Roadmap Report export.
 *   GET /api/reports/executive?tenant=<t|all>&format=pdf|docx|html&scope=collective
 * Per-tenant (any authorized user for their tenant) or collective/fleet-wide
 * (super-admin only). Sections: executive summary (deterministic + optional AI),
 * posture, top migration priorities, remediation recommendations, migration
 * roadmap, and a per-tenant breakdown for the collective view.
 */

const SEV_COLOR: Record<string, string> = { critical: '#b91c1c', high: '#c2410c', medium: '#a16207', low: '#475569' };

// ---------------------------------------------------------------- shared ------
// Roadmap "Migration Roadmap" visuals (phased timeline + three-wave execution
// schedule), shared by the HTML, PDF and DOCX exports so every format agrees.
// Light-theme hexes (reports render on white); mirror the in-app modal content.
const STATUS_HEX: Record<string, string> = { Complete: '#15803d', 'In progress': '#a16207', Planned: '#0369a1' };

interface TimelineBand { phase: string; shortName: string; window: string; status: string; start: number; end: number; }
/** Lay the deterministic roadmap phases onto a shared year axis (a mini-Gantt).
 * Windows look like "2024–2025", "2027–2030" or "by 2033"; an open-ended "by"
 * window starts where the previous phase ended. */
const roadmapTimeline = (r: RoadmapReport): { bands: TimelineBand[]; axisMin: number; axisMax: number; ticks: number[] } => {
  const phases = r.roadmap;
  const allYears = phases.flatMap(p => (p.window.match(/\d{4}/g) || []).map(Number));
  const axisMin = allYears.length ? Math.min(...allYears) : new Date().getFullYear();
  const axisMax = allYears.length ? Math.max(...allYears) : axisMin + 1;
  let prevEnd = axisMin;
  const bands: TimelineBand[] = phases.map(p => {
    const yrs = (p.window.match(/\d{4}/g) || []).map(Number);
    let start: number; let end: number;
    if (/by/i.test(p.window) && yrs.length === 1) { start = prevEnd; end = yrs[0]; }
    else if (yrs.length >= 2) { start = yrs[0]; end = yrs[yrs.length - 1]; }
    else if (yrs.length === 1) { start = yrs[0]; end = yrs[0] + 1; }
    else { start = prevEnd; end = prevEnd + 1; }
    prevEnd = Math.max(prevEnd, end);
    return { phase: p.phase, shortName: p.phase.split(/\s[—–-]\s/)[0], window: p.window, status: p.status, start, end };
  });
  const ticks: number[] = [];
  for (let y = axisMin; y <= axisMax; y++) ticks.push(y);
  return { bands, axisMin, axisMax, ticks };
};
const tlPct = (y: number, min: number, max: number): number => (max > min ? ((y - min) / (max - min)) * 100 : 0);

interface Wave { title: string; window: string; accentHex: string; count: number | null; countLabel: string; scope: string; extra?: string; }
/** The three-wave execution schedule (Data in Transit / Data at Rest /
 * Trust & Identity), with in-scope asset counts from the CBOM. */
const roadmapWaves = (r: RoadmapReport): Wave[] => {
  const f = r.migrationFriction;
  return [
    {
      title: 'Wave 1 — Data in Transit', window: '2025 – 2027', accentHex: '#0284c7',
      count: f?.kexAssets ?? 0, countLabel: 'key-establishment assets in scope',
      scope: 'Post-quantum key establishment across TLS, IPsec and SSH to neutralize "Harvest Now, Decrypt Later" capture. Start with hybrid X25519MLKEM768 on ingress, then extend to messaging, databases and transaction channels.',
    },
    {
      title: 'Wave 2 — Data at Rest', window: '2026 – 2028', accentHex: '#7c3aed',
      count: null, countLabel: '',
      scope: 'Quantum-safe symmetric protection (AES-256) and key-hierarchy hardening across storage, databases, applications and backups. Rotate envelope / data-encryption keys and confirm 256-bit strength end to end.',
    },
    {
      title: 'Wave 3 — Trust & Identity', window: '2027 – 2030', accentHex: '#15803d',
      count: f?.signingAssets ?? 0, countLabel: 'signature / trust-anchor assets in scope',
      scope: 'Post-quantum authentication, PKI and digital signatures (ML-DSA, with SLH-DSA / LMS-XMSS for firmware and roots of trust), extending into operating systems, middleware and secure-boot chains.',
      extra: (f?.firmwareOrRootAssets ?? 0) > 0 ? `${f?.firmwareOrRootAssets} are firmware / root-of-trust keys — the fixed-slot hard case (may need header re-layout or hardware changes, not a config switch).` : '',
    },
  ];
};

// ---------------------------------------------------------------- PDF --------
const buildPdf = (r: RoadmapReport, res: Response) => {
  const doc = new PDFDocument({ size: 'A4', margin: 50 });
  doc.pipe(res);
  const cyan = '#0284c7', slate = '#475569', navy = '#0f172a';
  const rule = () => { doc.moveTo(50, doc.y + 4).lineTo(545, doc.y + 4).strokeColor('#e2e8f0').stroke(); doc.moveDown(0.8); };
  const h = (t: string) => { doc.moveDown(0.8).fillColor(navy).fontSize(13).text(t); doc.moveDown(0.3); };

  // Header (with risk-grade badge on the right)
  const gradeColor = r.riskGrade[0] === 'F' ? '#b91c1c' : r.riskGrade[0] === 'D' ? '#c2410c' : r.riskGrade[0] === 'C' ? '#a16207' : r.riskGrade[0] === 'B' ? '#0369a1' : '#15803d';
  const topY = doc.y;
  doc.fillColor('#b91c1c').fontSize(8).text('CONFIDENTIAL', 50, topY);
  doc.fillColor(navy).fontSize(22).text('quarkshield', 50, doc.y + 2);
  doc.fillColor(cyan).fontSize(13).text('Executive Post-Quantum Cryptography Roadmap Report');
  doc.moveDown(0.4).fillColor(slate).fontSize(10)
    .text(`Prepared for: ${r.scopeLabel}${r.collective ? `  ·  ${r.totals.tenants} tenants` : ''}`)
    .text(`Generated: ${r.generatedAt}   ·   Report ID: ${r.reportId}`);
  // Grade badge, top-right
  doc.fillColor(gradeColor).fontSize(34).text(r.riskGrade, 470, topY + 6, { width: 75, align: 'right' });
  doc.fillColor(slate).fontSize(8).text('RISK GRADE', 470, topY + 44, { width: 75, align: 'right' });
  doc.moveTo(50, doc.y + 6).lineTo(545, doc.y + 6).strokeColor(cyan).stroke();
  doc.moveDown(1);

  // Executive summary
  h('Executive Summary');
  doc.fillColor('#111').fontSize(10).text(r.summary, { align: 'justify' });

  // Posture snapshot
  h('Cryptographic Posture');
  doc.fillColor('#111').fontSize(10);
  ([
    ['Endpoints scanned', String(r.totals.machines)],
    ['Cryptographic assets', String(r.totals.assets)],
    ['Quantum-vulnerable', `${r.totals.vulnerable} (${r.totals.vulnPct}%)`],
    ['Harvest-Now-Decrypt-Later exposed', String(r.totals.hndlExposed)],
    ['Configuration findings', String(r.totals.configFindings)],
    ['Post-quantum ready', String(r.totals.pqcReady)],
    ['Quantum risk score', `${r.riskScore} / 100  (grade ${r.riskGrade})`],
  ]).forEach(([k, v]) => doc.text(`${k}:  `, { continued: true }).fillColor(cyan).text(String(v)).fillColor('#111'));
  doc.moveDown(0.5);
  doc.fillColor(r.mosca.verdict === 'ON TRACK' ? '#15803d' : '#b91c1c').fontSize(11).text(`Mosca verdict (X + Y > Z): ${r.mosca.verdict}`);
  doc.fillColor(slate).fontSize(9).text(r.mosca.detail, { align: 'justify' });

  // Cryptographic purpose breakdown (P1)
  if (r.purposeBreakdown?.length) {
    h('Cryptographic Purpose Breakdown');
    doc.fillColor(slate).fontSize(9).text('Purpose                         Vuln   Threat urgency');
    rule();
    r.purposeBreakdown.forEach(p => {
      doc.fillColor('#111').fontSize(9).text(
        `${p.label.padEnd(30).slice(0, 30)}  ${String(p.count).padStart(4)}   ${p.urgencyLabel}`
      );
    });
    doc.moveDown(0.3);
  }

  // Migration size impact — "what breaks" (P2)
  if (r.migrationFriction && (r.migrationFriction.signingAssets || r.migrationFriction.kexAssets)) {
    h('Migration Size Impact — "What Breaks"');
    doc.fillColor('#b91c1c').fontSize(10).text(r.migrationFriction.headline);
    doc.fillColor(slate).fontSize(9).text(r.migrationFriction.detail, { align: 'justify' });
    doc.moveDown(0.3);
  }

  // Firmware / root-of-trust readiness — INFERRED, not measured (axis #4 interim)
  if (r.firmwareRootInference && r.firmwareRootInference.inferredRootAssets > 0) {
    const fri = r.firmwareRootInference;
    h('Firmware / Root-of-Trust Readiness (Inferred)');
    doc.fillColor('#92400e').fontSize(8).text('INFERRED — not a measured firmware scan.');
    doc.fillColor('#b45309').fontSize(10).text(fri.headline);
    doc.fillColor(slate).fontSize(9).text(fri.detail, { align: 'justify' });
    doc.fillColor(slate).fontSize(8).text(fri.caveat, { align: 'justify' });
    doc.fillColor('#64748b').fontSize(8).text(fri.measuredSuccessor, { align: 'justify' });
    doc.moveDown(0.3);
  }

  // FIPS algorithm compliance (CMVP/FIPS Stage 1, axis A1)
  if (r.fipsCompliance?.assessed) {
    const fc = r.fipsCompliance;
    h('FIPS Algorithm Compliance');
    doc.fillColor(fc.disallowedNow ? '#b91c1c' : '#15803d').fontSize(10).text(fc.headline);
    if (fc.topDisallowed.length) {
      doc.fillColor(slate).fontSize(9).text('Non-compliant today                Count   Standard');
      rule();
      fc.topDisallowed.forEach(d => doc.fillColor('#111').fontSize(9).text(
        `${d.algorithm.padEnd(32).slice(0, 32)}  ${String(d.count).padStart(5)}   ${d.standard}`));
    }
    if (fc.sunsetting.length) {
      doc.moveDown(0.2).fillColor(slate).fontSize(9).text('Approved, sunset scheduled         Count   Disallowed after');
      rule();
      fc.sunsetting.forEach(s => doc.fillColor('#111').fontSize(9).text(
        `${s.algorithm.padEnd(32).slice(0, 32)}  ${String(s.count).padStart(5)}   ${s.disallowedAfter}${s.draft ? ' (draft)' : ''}`));
    }
    doc.moveDown(0.2).fillColor(slate).fontSize(8).text(fc.note, { align: 'justify' });
    doc.moveDown(0.3);
  }

  // Top priorities
  h('Top Migration Priorities');
  if (r.priorities.length === 0) doc.fillColor('#111').fontSize(10).text('No quantum-vulnerable assets identified.');
  r.priorities.forEach((p: Priority) => {
    doc.fillColor(SEV_COLOR[p.severity] || slate).fontSize(10).text(`P${p.rank}  [${p.severity.toUpperCase()}]  ${p.title}`, { continued: false });
    doc.fillColor('#333').fontSize(9).text(`     ${p.rationale}`);
    doc.moveDown(0.15);
  });

  // Remediation
  h('Remediation Recommendations');
  r.remediation.forEach((rem) => {
    doc.fillColor(navy).fontSize(10).text(`${rem.finding}  →  ${rem.replacement}`);
    doc.fillColor(slate).fontSize(9).text(`     Standard: ${rem.standard}   ·   Effort: ${rem.effort}`);
    doc.fillColor('#333').fontSize(9).text(`     ${rem.how}`);
    doc.moveDown(0.2);
  });

  // Roadmap
  h('Migration Roadmap');
  // Phased timeline (mini-Gantt over a shared year axis)
  {
    const tl = roadmapTimeline(r);
    const x0 = 165, xEnd = 540, trackW = xEnd - x0;
    const yearToX = (y: number) => x0 + (trackW * tlPct(y, tl.axisMin, tl.axisMax)) / 100;
    const axisY = doc.y;
    doc.fontSize(7).fillColor(slate);
    tl.ticks.forEach(y => doc.text(String(y), yearToX(y) - 12, axisY, { width: 24, align: 'center', lineBreak: false }));
    let rowY = axisY + 13;
    const rowH = 14;
    tl.bands.forEach(b => {
      if (rowY + rowH > 790) { doc.addPage(); rowY = 50; }
      doc.fillColor(navy).fontSize(8).text(b.shortName, 50, rowY + 1, { width: 108, lineBreak: false });
      doc.save().roundedRect(x0, rowY, trackW, 10, 2).fill('#eef2f7').restore();
      const left = yearToX(b.start);
      const w = Math.max(yearToX(b.end) - left, 20);
      doc.save().roundedRect(left, rowY, w, 10, 2).fill(STATUS_HEX[b.status] || '#0369a1').restore();
      doc.fillColor('#fff').fontSize(6).text(b.window, left + 3, rowY + 2.4, { width: w - 5, lineBreak: false });
      rowY += rowH;
    });
    doc.x = 50; doc.y = rowY + 6;
  }
  r.roadmap.forEach((ph) => {
    doc.fillColor(navy).fontSize(10).text(`${ph.phase}  (${ph.window})  —  ${ph.status}`);
    doc.fillColor(slate).fontSize(8).text(`     Mandate: ${ph.mandate}`);
    ph.actions.forEach(a => doc.fillColor('#333').fontSize(9).text(`     • ${a}`));
    doc.moveDown(0.2);
  });

  // Three-wave execution schedule
  h('Three-Wave Execution Schedule');
  doc.fillColor(slate).fontSize(9).text("Sequence the migration by what the crypto protects. Windows are quantum-safe transition targets aligned to the phased roadmap above — adjust to your own risk profile. Counts are from this scope's CBOM.", { align: 'justify' });
  doc.moveDown(0.3);
  roadmapWaves(r).forEach(w => {
    doc.fillColor(w.accentHex).fontSize(10).text(w.title, { continued: true }).fillColor(slate).fontSize(9).text(`     Target ${w.window}`);
    doc.fillColor('#333').fontSize(9).text(`     ${w.scope}`, { align: 'justify' });
    if (w.count !== null && w.count !== undefined) doc.fillColor(slate).fontSize(9).text(`     ${w.count} ${w.countLabel}`);
    if (w.extra) doc.fillColor('#b45309').fontSize(8).text(`     ${w.extra}`);
    doc.moveDown(0.25);
  });

  // Per-tenant (collective)
  if (r.collective && r.perTenant.length) {
    h('Per-Tenant Breakdown');
    doc.fillColor(slate).fontSize(9).text('Tenant                          Assets   Vulnerable   %     Top asset');
    rule();
    r.perTenant.forEach(t => {
      doc.fillColor('#111').fontSize(9).text(
        `${t.tenant.padEnd(30).slice(0, 30)}  ${String(t.assets).padStart(5)}   ${String(t.vulnerable).padStart(9)}   ${String(t.vulnPct).padStart(3)}   ${t.topRisk}`
      );
    });
  }

  // How the grade is calculated
  h('How This Grade Is Calculated');
  doc.fillColor('#333').fontSize(9).text(
    `QuarkShield scores each scope on a 0–100 quantum-risk scale (0 = fully post-quantum, 100 = critical) and maps it to an A+…F letter — the same engine the live console uses, so the dashboard and this report agree. The score is a weighted blend of four factors measured from the cryptographic inventory:`,
    { align: 'justify' });
  doc.moveDown(0.2);
  r.gradeDrivers.forEach(d => {
    doc.fillColor(navy).fontSize(9).text(`${d.label}  —  ${d.points} / ${d.max} pts`, { continued: false });
    doc.fillColor(slate).fontSize(8).text(`     ${d.detail}`);
  });
  doc.moveDown(0.2).fillColor(navy).fontSize(10).text(`Quantum Risk Score: ${r.riskScore} / 100   →   Grade ${r.riskGrade}`);
  doc.fillColor(slate).fontSize(8).text(`Grade bands (risk score):  ${gradeBandLegend()}.  Lower is better.`);

  // Projected grade after remediation
  h('Projected Grade After Remediation');
  doc.fillColor('#111').fontSize(9)
    .text(`Current:  `, { continued: true }).fillColor(cyan).text(`${r.projection.current.grade}  (${r.projection.current.score}/100)`).fillColor('#111')
    .text(`If configuration findings cleared:  `, { continued: true }).fillColor(cyan).text(`${r.projection.afterConfigFix.grade}  (${r.projection.afterConfigFix.score}/100)`).fillColor('#111')
    .text(`Full PQC migration of vulnerable assets:  `, { continued: true }).fillColor('#15803d').text(`${r.projection.afterFullMigration.grade}  (${r.projection.afterFullMigration.score}/100)`).fillColor('#111');
  doc.moveDown(0.3);
  if (r.projection.toTarget) {
    doc.fillColor('#b91c1c').fontSize(10).text(`To reach ${r.targetGrade} or better:`);
    doc.fillColor('#333').fontSize(9).text(
      `Migrate ${r.projection.toTarget.migrateVulnerable} of the ${r.totals.vulnerable} quantum-vulnerable assets to PQC${r.projection.toTarget.clearConfig ? ` and clear the ${r.projection.toTarget.clearConfig} configuration findings` : ''} → projected ${r.projection.toTarget.grade} (${r.projection.toTarget.score}/100). Prioritize the ${r.totals.hndlExposed} Harvest-Now-Decrypt-Later assets (key establishment / edge TLS) first — they carry the most weight and are harvestable today.`,
      { align: 'justify' });
  } else {
    doc.fillColor('#15803d').fontSize(9).text(`This scope is already at ${r.targetGrade} or better. Maintain continuous CBOM attestation to hold the grade.`);
  }

  doc.moveDown(1.2).fillColor(slate).fontSize(8).text(
    'Prepared by QuarkShield.ai. Migrate classical RSA/ECC to NIST FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA) per NSA CNSA 2.0 and OMB M-23-02. Figures are computed from the tenant cryptographic inventory (CBOM).',
    { align: 'left' }
  );
  doc.end();
};

// --------------------------------------------------------------- DOCX --------
const cell = (t: string, bold = false, w = 25) => new TableCell({ width: { size: w, type: WidthType.PERCENTAGE }, children: [new Paragraph({ children: [new TextRun({ text: t, bold })] })] });

const buildDocx = async (r: RoadmapReport): Promise<Buffer> => {
  const posture = new Table({
    width: { size: 100, type: WidthType.PERCENTAGE },
    rows: [
      new TableRow({ children: [cell('Metric', true, 50), cell('Value', true, 50)] }),
      new TableRow({ children: [cell('Endpoints scanned', false, 50), cell(String(r.totals.machines), false, 50)] }),
      new TableRow({ children: [cell('Cryptographic assets', false, 50), cell(String(r.totals.assets), false, 50)] }),
      new TableRow({ children: [cell('Quantum-vulnerable', false, 50), cell(`${r.totals.vulnerable} (${r.totals.vulnPct}%)`, false, 50)] }),
      new TableRow({ children: [cell('Harvest-Now-Decrypt-Later exposed', false, 50), cell(String(r.totals.hndlExposed), false, 50)] }),
      new TableRow({ children: [cell('Configuration findings', false, 50), cell(String(r.totals.configFindings), false, 50)] }),
      new TableRow({ children: [cell('Post-quantum ready', false, 50), cell(String(r.totals.pqcReady), false, 50)] }),
      new TableRow({ children: [cell('Quantum risk score', false, 50), cell(`${r.riskScore} / 100  (grade ${r.riskGrade})`, false, 50)] }),
    ],
  });

  const remTable = new Table({
    width: { size: 100, type: WidthType.PERCENTAGE },
    rows: [
      new TableRow({ children: [cell('Finding', true, 25), cell('Replacement', true, 30), cell('Standard', true, 25), cell('Effort', true, 20)] }),
      ...r.remediation.map(rem => new TableRow({ children: [cell(rem.finding, false, 25), cell(rem.replacement, false, 30), cell(rem.standard, false, 25), cell(rem.effort, false, 20)] })),
    ],
  });

  const children: any[] = [
    new Paragraph({ children: [new TextRun({ text: 'CONFIDENTIAL', bold: true, color: 'B91C1C', size: 16 })] }),
    new Paragraph({ text: 'QuarkShield', heading: HeadingLevel.TITLE }),
    new Paragraph({ text: 'Executive Post-Quantum Cryptography Roadmap Report', heading: HeadingLevel.HEADING_2 }),
    new Paragraph({ children: [new TextRun({ text: `Risk Grade: ${r.riskGrade}`, bold: true, size: 28 })] }),
    new Paragraph(`Prepared for: ${r.scopeLabel}${r.collective ? `  ·  ${r.totals.tenants} tenants` : ''}`),
    new Paragraph(`Generated: ${r.generatedAt}   ·   Report ID: ${r.reportId}`),
    new Paragraph({ text: 'Executive Summary', heading: HeadingLevel.HEADING_1 }),
    new Paragraph({ children: [new TextRun(r.summary)] }),
    new Paragraph({ text: 'Cryptographic Posture', heading: HeadingLevel.HEADING_1 }),
    posture,
    new Paragraph({ children: [new TextRun({ text: `Mosca verdict (X + Y > Z): ${r.mosca.verdict}`, bold: true })] }),
    new Paragraph(r.mosca.detail),
    ...(r.purposeBreakdown?.length ? [
      new Paragraph({ text: 'Cryptographic Purpose Breakdown', heading: HeadingLevel.HEADING_1 }),
      new Table({
        width: { size: 100, type: WidthType.PERCENTAGE },
        rows: [
          new TableRow({ children: [cell('Purpose', true, 30), cell('Vulnerable', true, 15), cell('Threat urgency', true, 35), cell('NIST target', true, 20)] }),
          ...r.purposeBreakdown.map(p => new TableRow({ children: [cell(p.label, false, 30), cell(String(p.count), false, 15), cell(p.urgencyLabel, false, 35), cell(p.standard, false, 20)] })),
        ],
      }),
    ] : []),
    ...(r.migrationFriction && (r.migrationFriction.signingAssets || r.migrationFriction.kexAssets) ? [
      new Paragraph({ text: 'Migration Size Impact — "What Breaks"', heading: HeadingLevel.HEADING_1 }),
      new Paragraph({ children: [new TextRun({ text: r.migrationFriction.headline, bold: true })] }),
      new Paragraph(r.migrationFriction.detail),
    ] : []),
    ...(r.firmwareRootInference && r.firmwareRootInference.inferredRootAssets > 0 ? [
      new Paragraph({ text: 'Firmware / Root-of-Trust Readiness (Inferred)', heading: HeadingLevel.HEADING_1 }),
      new Paragraph({ children: [new TextRun({ text: 'INFERRED — not a measured firmware scan.', bold: true, italics: true })] }),
      new Paragraph({ children: [new TextRun({ text: r.firmwareRootInference.headline, bold: true })] }),
      new Paragraph(r.firmwareRootInference.detail),
      new Paragraph(r.firmwareRootInference.caveat),
      new Paragraph(r.firmwareRootInference.measuredSuccessor),
    ] : []),
    ...(r.fipsCompliance?.assessed ? [
      new Paragraph({ text: 'FIPS Algorithm Compliance', heading: HeadingLevel.HEADING_1 }),
      new Paragraph({ children: [new TextRun({ text: r.fipsCompliance.headline, bold: true })] }),
      ...(r.fipsCompliance.topDisallowed.length || r.fipsCompliance.sunsetting.length ? [new Table({
        width: { size: 100, type: WidthType.PERCENTAGE },
        rows: [
          new TableRow({ children: [cell('Algorithm', true, 35), cell('Status', true, 25), cell('Count', true, 10), cell('Standard / sunset', true, 30)] }),
          ...r.fipsCompliance.topDisallowed.map(d => new TableRow({ children: [cell(d.algorithm, false, 35), cell('Non-compliant today', false, 25), cell(String(d.count), false, 10), cell(d.standard, false, 30)] })),
          ...r.fipsCompliance.sunsetting.map(s => new TableRow({ children: [cell(s.algorithm, false, 35), cell('Approved — sunset scheduled', false, 25), cell(String(s.count), false, 10), cell(`Disallowed after ${s.disallowedAfter}${s.draft ? ' (draft)' : ''}`, false, 30)] })),
        ],
      })] : []),
      new Paragraph({ children: [new TextRun({ text: r.fipsCompliance.note, italics: true, size: 16 })] }),
    ] : []),
    new Paragraph({ text: 'Top Migration Priorities', heading: HeadingLevel.HEADING_1 }),
    ...(r.priorities.length ? r.priorities.map(p => new Paragraph({ children: [new TextRun({ text: `P${p.rank} [${p.severity.toUpperCase()}] ${p.title}`, bold: true }), new TextRun({ text: ` — ${p.rationale}` })] })) : [new Paragraph('No quantum-vulnerable assets identified.')]),
    new Paragraph({ text: 'Remediation Recommendations', heading: HeadingLevel.HEADING_1 }),
    remTable,
    ...r.remediation.map(rem => new Paragraph({ children: [new TextRun({ text: `${rem.finding}: `, bold: true }), new TextRun(rem.how)] })),
    new Paragraph({ text: 'Migration Roadmap', heading: HeadingLevel.HEADING_1 }),
    new Table({
      width: { size: 100, type: WidthType.PERCENTAGE },
      rows: [
        new TableRow({ children: [cell('Phase', true, 45), cell('Window', true, 22), cell('Status', true, 33)] }),
        ...r.roadmap.map(ph => new TableRow({ children: [cell(ph.phase, false, 45), cell(ph.window, false, 22), cell(ph.status, false, 33)] })),
      ],
    }),
    ...r.roadmap.flatMap(ph => [
      new Paragraph({ children: [new TextRun({ text: `${ph.phase} (${ph.window}) — ${ph.status}`, bold: true })] }),
      new Paragraph({ children: [new TextRun({ text: `Mandate: ${ph.mandate}`, italics: true })] }),
      ...ph.actions.map(a => new Paragraph({ text: a, bullet: { level: 0 } })),
    ]),
    new Paragraph({ text: 'Three-Wave Execution Schedule', heading: HeadingLevel.HEADING_1 }),
    new Paragraph("Sequence the migration by what the crypto protects. Windows are quantum-safe transition targets aligned to the phased roadmap above — adjust to your own risk profile. Counts are from this scope's CBOM."),
    new Table({
      width: { size: 100, type: WidthType.PERCENTAGE },
      rows: [
        new TableRow({ children: [cell('Wave', true, 22), cell('Target window', true, 16), cell('In scope', true, 16), cell('Technical scope', true, 46)] }),
        ...roadmapWaves(r).map(w => new TableRow({ children: [
          cell(w.title, false, 22),
          cell(w.window, false, 16),
          cell(w.count !== null && w.count !== undefined ? `${w.count} ${w.countLabel}` : '—', false, 16),
          cell(w.scope + (w.extra ? ` ${w.extra}` : ''), false, 46),
        ] })),
      ],
    }),
  ];

  // How the grade is calculated
  children.push(new Paragraph({ text: 'How This Grade Is Calculated', heading: HeadingLevel.HEADING_1 }));
  children.push(new Paragraph('QuarkShield scores each scope on a 0–100 quantum-risk scale (0 = fully post-quantum, 100 = critical) and maps it to an A+…F letter — the same engine the live console uses, so the dashboard and this report agree. The score is a weighted blend of four factors measured from the cryptographic inventory:'));
  children.push(new Table({
    width: { size: 100, type: WidthType.PERCENTAGE },
    rows: [
      new TableRow({ children: [cell('Factor', true, 30), cell('Weight', true, 12), cell('Points', true, 13), cell('What it measures', true, 45)] }),
      ...r.gradeDrivers.map(d => new TableRow({ children: [cell(d.label, false, 30), cell(String(d.max), false, 12), cell(`${d.points} / ${d.max}`, false, 13), cell(d.detail, false, 45)] })),
      new TableRow({ children: [cell('Quantum Risk Score', true, 30), cell('100', true, 12), cell(`${r.riskScore} / 100`, true, 13), cell(`Grade ${r.riskGrade}`, true, 45)] }),
    ],
  }));
  children.push(new Paragraph({ children: [new TextRun({ text: `Grade bands (risk score): ${gradeBandLegend()}. Lower is better.`, italics: true, size: 16 })] }));

  // Projected grade after remediation
  children.push(new Paragraph({ text: 'Projected Grade After Remediation', heading: HeadingLevel.HEADING_1 }));
  children.push(new Table({
    width: { size: 100, type: WidthType.PERCENTAGE },
    rows: [
      new TableRow({ children: [cell('Scenario', true, 60), cell('Projected grade', true, 40)] }),
      new TableRow({ children: [cell('Current', false, 60), cell(`${r.projection.current.grade} (${r.projection.current.score}/100)`, false, 40)] }),
      new TableRow({ children: [cell('Configuration findings cleared', false, 60), cell(`${r.projection.afterConfigFix.grade} (${r.projection.afterConfigFix.score}/100)`, false, 40)] }),
      new TableRow({ children: [cell('Full PQC migration of vulnerable assets', false, 60), cell(`${r.projection.afterFullMigration.grade} (${r.projection.afterFullMigration.score}/100)`, false, 40)] }),
    ],
  }));
  children.push(new Paragraph({ children: [new TextRun({
    text: r.projection.toTarget
      ? `To reach ${r.targetGrade} or better: migrate ${r.projection.toTarget.migrateVulnerable} of the ${r.totals.vulnerable} quantum-vulnerable assets to PQC${r.projection.toTarget.clearConfig ? ` and clear the ${r.projection.toTarget.clearConfig} configuration findings` : ''} → projected ${r.projection.toTarget.grade} (${r.projection.toTarget.score}/100). Prioritize the ${r.totals.hndlExposed} Harvest-Now-Decrypt-Later assets first — they carry the most weight and are harvestable today.`
      : `This scope is already at ${r.targetGrade} or better. Maintain continuous CBOM attestation to hold the grade.`,
    bold: true })] }));

  if (r.collective && r.perTenant.length) {
    children.push(new Paragraph({ text: 'Per-Tenant Breakdown', heading: HeadingLevel.HEADING_1 }));
    children.push(new Table({
      width: { size: 100, type: WidthType.PERCENTAGE },
      rows: [
        new TableRow({ children: [cell('Tenant', true, 40), cell('Assets', true, 15), cell('Vulnerable', true, 20), cell('%', true, 10), cell('Top asset', true, 15)] }),
        ...r.perTenant.map(t => new TableRow({ children: [cell(t.tenant, false, 40), cell(String(t.assets), false, 15), cell(String(t.vulnerable), false, 20), cell(String(t.vulnPct), false, 10), cell(t.topRisk, false, 15)] })),
      ],
    }));
  }

  children.push(new Paragraph({ text: '' }));
  children.push(new Paragraph({ alignment: AlignmentType.LEFT, children: [new TextRun({ text: 'Prepared by QuarkShield.ai. Migrate classical RSA/ECC to NIST FIPS 203/204 per NSA CNSA 2.0 and OMB M-23-02. Figures computed from the tenant CBOM.', italics: true, size: 16 })] }));

  const doc = new Document({ sections: [{ children }] });
  return Packer.toBuffer(doc);
};

// --------------------------------------------------------------- HTML --------
const esc = (s: string) => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c] as string));
export const buildHtml = (r: RoadmapReport): string => `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>QuarkShield PQC Roadmap — ${esc(r.scopeLabel)}</title>
<style>
:root{--navy:#0f172a;--cyan:#0284c7;--slate:#475569;--bg:#f8fafc;--card:#fff;--line:#e2e8f0}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:#0f172a;font:15px/1.55 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif}
.wrap{max-width:900px;margin:0 auto;padding:32px 20px}
.head{border-bottom:3px solid var(--cyan);padding-bottom:16px;margin-bottom:8px;display:flex;justify-content:space-between;align-items:flex-start;gap:16px;flex-wrap:wrap}
.wordmark{font-size:26px;font-weight:800;color:var(--navy);font-family:Georgia,'Times New Roman',serif;letter-spacing:-.5px}
.wordmark em{font-style:italic;color:var(--cyan);font-weight:600}
.head .sub{color:var(--cyan);font-weight:600;margin-top:2px}
.conf{display:inline-block;font-size:10px;font-weight:800;letter-spacing:.08em;color:#b91c1c;border:1px solid #fecaca;background:#fef2f2;border-radius:4px;padding:2px 8px;margin-bottom:6px}
.grade{text-align:center;min-width:96px}
.grade .g{font-size:44px;font-weight:800;line-height:1;color:var(--navy)}
.grade .gl{font-size:10px;letter-spacing:.1em;color:var(--slate);text-transform:uppercase}
.grade.f .g{color:#b91c1c}.grade.d .g{color:#c2410c}.grade.c .g{color:#a16207}.grade.b .g{color:#0369a1}.grade.a .g{color:#15803d}
.meta{color:var(--slate);font-size:13px;margin:6px 0 0}
h2{color:var(--navy);font-size:18px;margin:28px 0 10px;border-bottom:1px solid var(--line);padding-bottom:6px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:12px 0}
.kpi{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
.kpi .n{font-size:22px;font-weight:800;color:var(--navy)}.kpi .l{font-size:12px;color:var(--slate);text-transform:uppercase;letter-spacing:.04em}
.verdict{border-radius:10px;padding:12px 14px;margin:10px 0;font-weight:600}
.verdict.warn{background:#fef2f2;border:1px solid #fecaca;color:#b91c1c}.verdict.ok{background:#f0fdf4;border:1px solid #bbf7d0;color:#15803d}
.verdict .d{font-weight:400;color:var(--slate);font-size:13px;margin-top:4px}
.pri{background:var(--card);border:1px solid var(--line);border-left:4px solid var(--slate);border-radius:8px;padding:10px 12px;margin:8px 0}
.pri.critical{border-left-color:#b91c1c}.pri.high{border-left-color:#c2410c}.pri.medium{border-left-color:#a16207}
.pri .t{font-weight:700}.pri .sev{font-size:11px;font-weight:800;text-transform:uppercase;padding:1px 6px;border-radius:4px;background:#f1f5f9;color:var(--slate);margin-right:8px}
.pri .r{color:var(--slate);font-size:13px;margin-top:3px}
table{width:100%;border-collapse:collapse;margin:8px 0;font-size:13px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{background:#f1f5f9;color:var(--navy)}
.phase{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px;margin:10px 0}
.phase h3{margin:0 0 2px;font-size:15px}.phase .m{color:var(--slate);font-size:12px;margin-bottom:6px}
.badge{font-size:11px;font-weight:700;padding:2px 8px;border-radius:999px;background:#e0f2fe;color:#0369a1;margin-left:6px}
.foot{color:var(--slate);font-size:12px;margin-top:28px;border-top:1px solid var(--line);padding-top:12px}
.timeline{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px;margin:10px 0 14px;overflow-x:auto}
.timeline .inner{min-width:560px}
.tl-legend{display:flex;gap:16px;flex-wrap:wrap;margin-bottom:10px;font-size:12px;color:var(--slate)}
.tl-legend span{display:inline-flex;align-items:center;gap:6px}
.tl-legend i{width:11px;height:11px;border-radius:3px;display:inline-block}
.tl-row{display:grid;grid-template-columns:150px 1fr;align-items:center;gap:8px;margin:5px 0}
.tl-row .lbl{font-size:12px;font-weight:600;color:var(--navy);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.tl-axis{position:relative;height:16px}
.tl-tick{position:absolute;transform:translateX(-50%);font-size:11px;color:var(--slate);white-space:nowrap}
.tl-track{position:relative;height:22px;background:#f1f5f9;border-radius:5px}
.tl-grid{position:absolute;top:0;bottom:0;width:1px;background:#e2e8f0}
.tl-bar{position:absolute;top:3px;bottom:3px;border-radius:4px;display:flex;align-items:center;padding-left:7px;color:#fff;font-size:11px;font-weight:700;overflow:hidden;white-space:nowrap}
.wave{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px;margin:8px 0}
.wave .wh{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap}
.wave .wt{font-weight:700;color:var(--navy)}
.wave .ww{font-size:12px;font-weight:700;padding:2px 9px;border-radius:999px;white-space:nowrap}
.wave .ws{color:var(--slate);font-size:13px;margin-top:4px}
.wave .wc{margin-top:6px;font-size:13px}.wave .wc b{font-size:16px}
.wave .we{color:#b45309;font-size:12px;margin-top:4px}
@media print{body{background:#fff}.kpi,.pri,.phase,.timeline,.wave{break-inside:avoid}}
</style></head><body><div class="wrap">
<div class="head">
<div>
<div class="conf">CONFIDENTIAL</div>
<div class="wordmark">quark<em>shield</em></div>
<div class="sub">Executive Post-Quantum Cryptography Roadmap Report</div>
<div class="meta">Prepared for: <strong>${esc(r.scopeLabel)}</strong>${r.collective ? ` · ${r.totals.tenants} tenants` : ''}<br>Generated: ${esc(r.generatedAt)} &nbsp;·&nbsp; Report ID: ${esc(r.reportId)}</div>
</div>
<div class="grade ${(r.riskGrade[0] || 'a').toLowerCase()}"><div class="g">${esc(r.riskGrade)}</div><div class="gl">Risk Grade</div></div>
</div>

<h2>Executive Summary</h2><p>${esc(r.summary)}</p>

<h2>Cryptographic Posture</h2>
<div class="kpis">
<div class="kpi"><div class="n">${r.totals.machines}</div><div class="l">Endpoints</div></div>
<div class="kpi"><div class="n">${r.totals.assets}</div><div class="l">Assets</div></div>
<div class="kpi"><div class="n">${r.totals.vulnerable} (${r.totals.vulnPct}%)</div><div class="l">Quantum-vulnerable</div></div>
<div class="kpi"><div class="n">${r.totals.hndlExposed}</div><div class="l">HNDL exposed</div></div>
<div class="kpi"><div class="n">${r.totals.configFindings}</div><div class="l">Config findings</div></div>
<div class="kpi"><div class="n">${r.totals.pqcReady}</div><div class="l">PQC-ready</div></div>
<div class="kpi"><div class="n" style="color:${r.gradeDrivers ? '' : ''}">${r.riskScore}/100</div><div class="l">Quantum risk score</div></div>
</div>
<div class="verdict ${r.mosca.verdict === 'ON TRACK' ? 'ok' : 'warn'}">Mosca verdict (X + Y &gt; Z): ${esc(r.mosca.verdict)}<div class="d">${esc(r.mosca.detail)}</div></div>

${r.purposeBreakdown?.length ? `<h2>Cryptographic Purpose Breakdown</h2>
<p style="color:var(--slate);font-size:13px;margin:4px 0 8px">What the quantum-vulnerable crypto is <em>used for</em> — key establishment is an immediate Harvest-Now-Decrypt-Later concern; signatures and trust anchors are a planned forgery concern that activates once a CRQC exists.</p>
<table><thead><tr><th>Purpose</th><th>Vulnerable</th><th>Threat urgency</th><th>NIST target</th></tr></thead><tbody>
${r.purposeBreakdown.map(p => `<tr><td><strong>${esc(p.label)}</strong></td><td>${p.count}</td><td>${esc(p.urgencyLabel)}</td><td>${esc(p.standard)}</td></tr>`).join('')}
</tbody></table>` : ''}

${r.migrationFriction && (r.migrationFriction.signingAssets || r.migrationFriction.kexAssets) ? `<h2>Migration Size Impact — "What Breaks"</h2>
<div class="verdict warn"><div>${esc(r.migrationFriction.headline)}</div><div class="d">${esc(r.migrationFriction.detail)}</div></div>` : ''}
${r.firmwareRootInference && r.firmwareRootInference.inferredRootAssets > 0 ? `<h2>Firmware / Root-of-Trust Readiness <span style="font-size:11px;font-weight:600;color:#b45309">(INFERRED — not a measured firmware scan)</span></h2>
<div class="verdict warn"><div>${esc(r.firmwareRootInference.headline)}</div><div class="d">${esc(r.firmwareRootInference.detail)}</div><div class="d" style="font-style:italic">${esc(r.firmwareRootInference.caveat)}</div><div class="d">${esc(r.firmwareRootInference.measuredSuccessor)}</div></div>` : ''}

${r.fipsCompliance?.assessed ? `<h2>FIPS Algorithm Compliance</h2>
<div class="verdict ${r.fipsCompliance.disallowedNow ? 'warn' : 'ok'}"><div>${esc(r.fipsCompliance.headline)}</div></div>
${r.fipsCompliance.topDisallowed.length || r.fipsCompliance.sunsetting.length ? `<table><thead><tr><th>Algorithm</th><th>Status</th><th>Count</th><th>Standard / sunset</th></tr></thead><tbody>
${r.fipsCompliance.topDisallowed.map(d => `<tr><td><strong>${esc(d.algorithm)}</strong></td><td>Non-compliant today</td><td>${d.count}</td><td>${esc(d.standard)}</td></tr>`).join('')}
${r.fipsCompliance.sunsetting.map(s => `<tr><td><strong>${esc(s.algorithm)}</strong></td><td>Approved — sunset scheduled</td><td>${s.count}</td><td>Disallowed after ${esc(s.disallowedAfter)}${s.draft ? ' (draft)' : ''}</td></tr>`).join('')}
</tbody></table>` : ''}
<p style="color:var(--slate);font-size:12px;margin:6px 0 8px">${esc(r.fipsCompliance.note)}</p>` : ''}

<h2>Top Migration Priorities</h2>
${r.priorities.length ? r.priorities.map(p => {
  const si = p.sizeImpact;
  const impact = si && si.findings.length ? `<div style="margin-top:8px;border-top:1px dashed var(--line);padding-top:8px"><div style="font-size:12px;font-weight:600;color:var(--navy)">What breaks if migrated: ${esc(si.from_algo.toUpperCase())} → ${esc(si.to_algo.toUpperCase())}${si.blowup ? ` · ${si.blowup}× larger` : ''} (${si.size_before || '?'} B → ${si.size_after} B)</div>${si.findings.map(f => `<div style="font-size:12px;color:var(--slate);margin-top:4px"><strong style="color:${f.severity === 'blocker' ? '#b91c1c' : f.severity === 'degraded' ? '#c2410c' : '#a16207'}">${esc(f.severity.toUpperCase())}</strong> · <strong>${esc(f.constraint_label)}</strong> — ${esc(f.rationale)} <em>Fix: ${esc(f.remediation)}</em></div>`).join('')}</div>` : '';
  return `<div class="pri ${p.severity}"><div class="t"><span class="sev">${esc(p.severity)}</span>P${p.rank} · ${esc(p.title)}</div><div class="r">${esc(p.rationale)}</div>${impact}</div>`;
}).join('') : '<p>No quantum-vulnerable assets identified.</p>'}

<h2>Remediation Recommendations</h2>
<table><thead><tr><th>Finding</th><th>Replacement</th><th>Standard</th><th>Effort</th></tr></thead><tbody>
${r.remediation.map(rem => `<tr><td><strong>${esc(rem.finding)}</strong><div style="color:var(--slate);font-size:12px;margin-top:3px">${esc(rem.how)}</div></td><td>${esc(rem.replacement)}</td><td>${esc(rem.standard)}</td><td>${esc(rem.effort)}</td></tr>`).join('')}
</tbody></table>

<h2>Migration Roadmap</h2>
${(() => {
  const tl = roadmapTimeline(r);
  return `<div class="timeline"><div class="inner">
<div class="tl-legend">${['Complete', 'In progress', 'Planned'].map(s => `<span><i style="background:${STATUS_HEX[s]}"></i>${s}</span>`).join('')}</div>
<div class="tl-row"><div></div><div class="tl-axis">${tl.ticks.map(y => `<div class="tl-tick" style="left:${tlPct(y, tl.axisMin, tl.axisMax)}%">${y}</div>`).join('')}</div></div>
${tl.bands.map(b => {
    const left = tlPct(b.start, tl.axisMin, tl.axisMax);
    const width = Math.max(tlPct(b.end, tl.axisMin, tl.axisMax) - left, 7);
    const c = STATUS_HEX[b.status] || '#0369a1';
    const grid = tl.ticks.map(y => `<div class="tl-grid" style="left:${tlPct(y, tl.axisMin, tl.axisMax)}%"></div>`).join('');
    return `<div class="tl-row"><div class="lbl" title="${esc(b.phase)}">${esc(b.shortName)}</div><div class="tl-track">${grid}<div class="tl-bar" style="left:${left}%;width:${width}%;background:${c}">${esc(b.window)}</div></div></div>`;
  }).join('')}
</div></div>`;
})()}
${r.roadmap.map(ph => `<div class="phase"><h3>${esc(ph.phase)} <span class="badge">${esc(ph.status)}</span></h3><div class="m">${esc(ph.window)} · ${esc(ph.mandate)}</div><ul>${ph.actions.map(a => `<li>${esc(a)}</li>`).join('')}</ul></div>`).join('')}

<h2>Three-Wave Execution Schedule</h2>
<p style="color:var(--slate);font-size:13px;margin:4px 0 8px">Sequence the migration by what the crypto protects. Windows are quantum-safe transition targets aligned to the phased roadmap above — adjust to your own risk profile. Asset counts are computed from this scope's cryptographic inventory.</p>
${roadmapWaves(r).map(w => `<div class="wave" style="border-left:4px solid ${w.accentHex}"><div class="wh"><div class="wt">${esc(w.title)}</div><span class="ww" style="background:${w.accentHex}1a;color:${w.accentHex};border:1px solid ${w.accentHex}55">Target ${esc(w.window)}</span></div><div class="ws">${esc(w.scope)}</div>${w.count !== null && w.count !== undefined ? `<div class="wc"><b style="color:${w.count > 0 ? w.accentHex : '#64748b'}">${w.count}</b> <span style="color:var(--slate);text-transform:uppercase;font-size:12px;letter-spacing:.03em">${esc(w.countLabel)}</span></div>` : ''}${w.extra ? `<div class="we">${esc(w.extra)}</div>` : ''}</div>`).join('')}

<h2>How This Grade Is Calculated</h2>
<p style="color:var(--slate);font-size:13px;margin:4px 0 10px">QuarkShield scores each scope on a <strong>0–100 quantum-risk scale</strong> (0 = fully post-quantum, 100 = critical) and maps it to an <strong>A+…F</strong> letter. The score is a weighted blend of four factors measured directly from the cryptographic inventory — the same engine the live console uses, so the dashboard and this report always agree. A "+" grade is always better than its plain letter.</p>
<table><thead><tr><th>Factor</th><th>Weight</th><th>This scope</th><th>Points</th><th>What it measures</th></tr></thead><tbody>
${r.gradeDrivers.map(d => `<tr><td><strong>${esc(d.label)}</strong></td><td>${d.max}</td><td>${Math.round(d.ratio * 100)}%</td><td><strong>${d.points}</strong> / ${d.max}</td><td style="color:var(--slate);font-size:12px">${esc(d.detail)}</td></tr>`).join('')}
<tr style="background:#f1f5f9"><td><strong>Total — Quantum Risk Score</strong></td><td><strong>100</strong></td><td></td><td><strong>${r.riskScore}</strong> / 100</td><td>Letter grade <strong>${esc(r.riskGrade)}</strong></td></tr>
</tbody></table>
<p style="color:var(--slate);font-size:12px;margin:6px 0 0"><strong>Grade bands (risk score):</strong> ${esc(gradeBandLegend())}. Lower is better. Higher weights on quantum-vulnerable exposure and Harvest-Now-Decrypt-Later mean the grade moves most when harvestable, Shor-breakable assets are remediated.</p>

<h2>Projected Grade After Remediation</h2>
<p style="color:var(--slate);font-size:13px;margin:4px 0 10px">What the grade becomes as remediation is applied, computed on the same scoring engine. Use this to set a target and size the work.</p>
<div class="kpis">
<div class="kpi"><div class="n" style="color:${r.gradeColor}">${esc(r.projection.current.grade)}</div><div class="l">Current · ${r.projection.current.score}/100</div></div>
<div class="kpi"><div class="n">${esc(r.projection.afterConfigFix.grade)}</div><div class="l">If config findings cleared · ${r.projection.afterConfigFix.score}/100</div></div>
<div class="kpi"><div class="n" style="color:#15803d">${esc(r.projection.afterFullMigration.grade)}</div><div class="l">Full PQC migration · ${r.projection.afterFullMigration.score}/100</div></div>
</div>
${r.projection.toTarget
  ? `<div class="verdict warn">To reach <strong>${esc(r.targetGrade)} or better</strong>: migrate <strong>${r.projection.toTarget.migrateVulnerable}</strong> of the ${r.totals.vulnerable} quantum-vulnerable assets to PQC${r.projection.toTarget.clearConfig ? ` and clear the <strong>${r.projection.toTarget.clearConfig}</strong> configuration findings` : ''} → projected <strong>${esc(r.projection.toTarget.grade)}</strong> (${r.projection.toTarget.score}/100).<div class="d">Prioritize the ${r.totals.hndlExposed} Harvest-Now-Decrypt-Later assets (key establishment / edge TLS) first — they carry the most weight and are harvestable today. Clearing weak keys and deprecated algorithms (the ${r.totals.configFindings} configuration findings) is the fastest quick win.</div></div>`
  : `<div class="verdict ok">This scope is already at ${esc(r.targetGrade)} or better. Maintain continuous CBOM attestation and migrate any remaining quantum-vulnerable assets to hold the grade.</div>`}

${r.collective && r.perTenant.length ? `<h2>Per-Tenant Breakdown</h2><table><thead><tr><th>Tenant</th><th>Assets</th><th>Vulnerable</th><th>%</th><th>Top asset</th></tr></thead><tbody>${r.perTenant.map(t => `<tr><td>${esc(t.tenant)}</td><td>${t.assets}</td><td>${t.vulnerable}</td><td>${t.vulnPct}</td><td>${esc(t.topRisk)}</td></tr>`).join('')}</tbody></table>` : ''}

<div class="foot">Prepared by QuarkShield.ai. Migrate classical RSA/ECC to NIST FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA) per NSA CNSA 2.0 and OMB M-23-02. Figures are computed from the cryptographic inventory (CBOM). Tip: use your browser's Print → Save as PDF for a shareable copy.</div>
</div></body></html>`;

// ------------------------------------------------------------ handler --------
export const exportExecutiveReport = async (req: Request, res: Response) => {
  try {
    const format = String(req.query.format || 'pdf').toLowerCase();
    const tenantParam = (req.query.tenant as string) || '';
    const collective = String(req.query.scope || '').toLowerCase() === 'collective' || tenantParam.toLowerCase() === 'all';

    if (collective) {
      if (!isSuperRole(req.user?.role)) {
        return res.status(403).json({ error: 'Fleet-wide (collective) reports require a super-admin.' });
      }
    }
    const tenant = collective ? '' : (tenantParam || req.user?.tenant || '');
    if (!collective && !tenant) return res.status(400).json({ error: 'A tenant is required.' });
    // Platform session: the fleet-wide (collective) roll-up is aggregate statistics; one
    // tenant's report is that tenant's data and needs its support-access grant.
    if (!collective && superNeedsGrant(req)) return denySupportAccess(res, tenant);

    const report = await buildRoadmapReport(collective ? { collective: true } : { collective: false, tenant });
    report.summary = await generateNarrative(report, collective ? undefined : tenant);

    const safeName = (collective ? 'fleet' : tenant).toLowerCase().replace(/[^a-z0-9]/g, '-');

    if (format === 'docx') {
      const buf = await buildDocx(report);
      res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document');
      res.setHeader('Content-Disposition', `attachment; filename="quarkshield-pqc-roadmap-${safeName}.docx"`);
      return res.send(buf);
    }
    if (format === 'html') {
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      return res.send(buildHtml(report));
    }
    if (format === 'json') {
      // In-app interactive PQC Roadmap view (purpose breakdown + size impact).
      return res.json(report);
    }
    if (format === 'pdf') {
      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('Content-Disposition', `attachment; filename="quarkshield-pqc-roadmap-${safeName}.pdf"`);
      return buildPdf(report, res);
    }
    return res.status(400).json({ error: "Unsupported format. Use 'pdf', 'docx', 'html' or 'json'." });
  } catch (err: any) {
    console.error('Error generating executive roadmap report:', err);
    if (!res.headersSent) res.status(500).json({ error: 'Failed to generate report.' });
  }
};

// ------------------------------------------------ stakeholders + email --------
const STAKEHOLDER_KEY = 'report_stakeholders';
const EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;
const scopeKey = (collective: boolean, tenant: string) => (collective ? '__fleet__' : (tenant || '').toUpperCase());

const resolveScope = (req: Request, tenantIn?: string, scopeIn?: string) => {
  // SECURITY: requireTenantAccess only inspects :tenant / ?tenant / headers — NOT the
  // request BODY. A tenant session must therefore be pinned to its OWN tenant here, or
  // a body-supplied `tenant`/`scope=collective` would exfiltrate another tenant's (or the
  // whole fleet's) report. Only a platform super role may target another tenant / collective.
  if (!isSuperRole(req.user?.role)) {
    return { collective: false, tenant: (req.user?.tenant || '').toString() };
  }
  const collective = String(scopeIn || '').toLowerCase() === 'collective' || String(tenantIn || '').toLowerCase() === 'all';
  const tenant = collective ? '' : (tenantIn || req.user?.tenant || '');
  return { collective, tenant };
};

export const getReportStakeholders = async (req: Request, res: Response) => {
  try {
    const { collective, tenant } = resolveScope(req, req.query.tenant as string, req.query.scope as string);
    if (collective && !isSuperRole(req.user?.role)) return res.status(403).json({ error: 'Super-admin required for fleet stakeholders.' });
    if (!collective && !tenant) return res.status(400).json({ error: 'A tenant is required.' });
    if (!collective && superNeedsGrant(req)) return denySupportAccess(res, tenant);
    const r = await pool.query('SELECT value FROM tenant_settings WHERE tenant_name = $1 AND key = $2', [scopeKey(collective, tenant), STAKEHOLDER_KEY]);
    let list: any[] = [];
    if (r.rows[0]?.value) { try { list = JSON.parse(r.rows[0].value); } catch { /* ignore */ } }
    return res.json({ stakeholders: Array.isArray(list) ? list : [] });
  } catch (err: any) {
    console.error('getReportStakeholders error:', err);
    res.status(500).json({ error: 'Failed to load stakeholders.' });
  }
};

export const saveReportStakeholders = async (req: Request, res: Response) => {
  try {
    const { tenant: tBody, scope, stakeholders } = req.body || {};
    const { collective, tenant } = resolveScope(req, tBody, scope);
    if (collective && !isSuperRole(req.user?.role)) return res.status(403).json({ error: 'Super-admin required for fleet stakeholders.' });
    if (!collective && !tenant) return res.status(400).json({ error: 'A tenant is required.' });
    if (!collective && superNeedsGrant(req)) return denySupportAccess(res, tenant);
    const clean = (Array.isArray(stakeholders) ? stakeholders : [])
      .filter((s: any) => s && typeof s.email === 'string' && EMAIL_RE.test(s.email.trim()))
      .slice(0, 50)
      .map((s: any) => ({ name: String(s.name || '').slice(0, 120), email: s.email.trim().slice(0, 200), role: String(s.role || '').slice(0, 80) }));
    await pool.query(
      `INSERT INTO tenant_settings (tenant_name, key, value) VALUES ($1, $2, $3)
       ON CONFLICT (tenant_name, key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()`,
      [scopeKey(collective, tenant), STAKEHOLDER_KEY, JSON.stringify(clean)]
    );
    return res.json({ success: true, stakeholders: clean });
  } catch (err: any) {
    console.error('saveReportStakeholders error:', err);
    res.status(500).json({ error: 'Failed to save stakeholders.' });
  }
};

export const sendRoadmapReport = async (req: Request, res: Response) => {
  try {
    const { tenant: tBody, scope, recipients } = req.body || {};
    const { collective, tenant } = resolveScope(req, tBody, scope);
    if (collective && !isSuperRole(req.user?.role)) return res.status(403).json({ error: 'Super-admin required for fleet reports.' });
    if (!collective && !tenant) return res.status(400).json({ error: 'A tenant is required.' });
    if (!collective && superNeedsGrant(req)) return denySupportAccess(res, tenant);

    let toList: { name?: string; email: string }[] = [];
    if (Array.isArray(recipients) && recipients.length) {
      toList = recipients.map((s: any) => ({ name: s?.name, email: String(s?.email || '').trim() }));
    } else {
      const r = await pool.query('SELECT value FROM tenant_settings WHERE tenant_name = $1 AND key = $2', [scopeKey(collective, tenant), STAKEHOLDER_KEY]);
      if (r.rows[0]?.value) { try { toList = JSON.parse(r.rows[0].value); } catch { /* ignore */ } }
    }
    toList = (toList || []).filter(s => s.email && EMAIL_RE.test(s.email));
    if (!toList.length) return res.status(400).json({ error: 'No valid recipients. Add stakeholders under Profile first.' });

    const report = await buildRoadmapReport(collective ? { collective: true } : { collective: false, tenant });
    report.summary = await generateNarrative(report, collective ? undefined : tenant);
    const html = buildHtml(report);
    const subject = `QuarkShield PQC Roadmap — ${report.scopeLabel} (Risk ${report.riskGrade})`;
    const text = `QuarkShield Executive PQC Roadmap Report for ${report.scopeLabel}. Risk grade ${report.riskGrade}. ${report.totals.vulnerable} of ${report.totals.assets} assets are quantum-vulnerable. This email contains the full report (priorities, remediation, migration roadmap).`;

    let sent = 0; const failed: string[] = [];
    for (const s of toList) {
      const r = await sendSupportEmail({ to: s.email, subject, html, text });
      if (r.success) sent++; else failed.push(s.email);
    }
    return res.json({ success: sent > 0, sent, failed, total: toList.length });
  } catch (err: any) {
    console.error('sendRoadmapReport error:', err);
    res.status(500).json({ error: 'Failed to send report.' });
  }
};
