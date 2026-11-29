'use strict';

const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const [vespdexPath, asphdexRoot, bansheePath, kinedexPath] = process.argv.slice(2);
if (!vespdexPath || !asphdexRoot || !bansheePath) {
    console.error('Usage: node scripts/verify-ecosystem.js <vespdex executable> <AsphDex checkout> <banshee executable> [kinedex executable]');
    process.exit(2);
}

const vespdex = path.resolve(vespdexPath);
const asphdex = path.resolve(asphdexRoot);
const banshee = path.resolve(bansheePath);
const kinedex = kinedexPath ? path.resolve(kinedexPath) : null;
const { inspect } = require(path.join(asphdex, 'js', 'behavior-report.js'));
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'vespdex ecosystem '));
const sample = path.join(work, 'benign.txt');
const capture = path.join(work, 'capture.json');
const reportPath = path.join(work, 'report.json');
const kinedexOut = path.join(work, 'kinedex-runs');

function digest(bytes) {
    return createHash('sha256').update(bytes).digest('hex');
}

function run(executable, args) {
    return execFileSync(executable, args, {
        cwd: work, timeout: 45000, maxBuffer: 8 * 1024 * 1024, windowsHide: true
    });
}

try {
    const benign = Buffer.from('VespDex benign interoperability fixture.\n');
    fs.writeFileSync(sample, benign);
    const staticReport = JSON.parse(run(process.execPath, [
        path.join(asphdex, 'bin', 'asphdex.js'), 'analyze', '--json',
        '--engine', 'js', '--privacy', sample
    ]));
    const sha = digest(benign);
    assert.equal(staticReport.hashes.sha256.toLowerCase(), sha);
    fs.writeFileSync(capture, JSON.stringify({
        schemaVersion: 1, caseId: 'ecosystem-001', sampleSha256: sha, source: 'synthetic-ecosystem',
        events: [
            { timestamp: '2026-11-21T10:00:02Z', kind: 'network-connection', detail: '192.0.2.1' },
            { timestamp: '2026-11-21T10:00:00Z', kind: 'file-write', detail: 'ignored.example.org' },
            { timestamp: '2026-11-21T10:00:01Z', kind: 'dns-query', detail: 'example.org' }
        ]
    }));

    const bytes = run(vespdex, [capture]);
    fs.writeFileSync(reportPath, bytes);
    const parsed = JSON.parse(bytes);
    assert.equal(parsed.tool, 'vespdex');
    assert.equal(parsed.sampleSha256, sha);
    run(vespdex, ['--validate', reportPath]);
    const summary = inspect(bytes, staticReport.hashes.sha256);
    assert.equal(summary.eventCount, 3);
    assert.equal(inspect(bytes, digest('different benign file')), null);

    const staticWithBehavior = JSON.parse(run(process.execPath, [
        path.join(asphdex, 'bin', 'asphdex.js'), 'analyze', '--json',
        '--engine', 'js', '--privacy', '--behavior', reportPath, sample
    ]));
    assert.equal(staticWithBehavior.behaviorObservation.eventCount, 3);
    assert.equal(staticWithBehavior.analysis.threatScore, staticReport.analysis.threatScore);
    assert.equal(staticWithBehavior.executionPolicy.sampleExecuted, false);

    const indicators = JSON.parse(run(banshee, ['behavior', reportPath]));
    assert.equal(indicators.sample_sha256, sha);
    assert.equal(indicators.event_count, 3);
    assert.deepEqual(
        indicators.observables.iocs.map(ioc => [ioc.value, ioc.first_line]).sort(),
        [['192.0.2.1', 3], ['example.org', 2]]
    );

    const result = {
        report_format: parsed.schemaVersion,
        asphdex_matching_hash: true,
        asphdex_rejected_other_hash: true,
        asphdex_cli_behavior_flag: true,
        banshee_network_indicators: indicators.observables.iocs.length,
        ignored_non_network_detail: true
    };

    if (kinedex) {
        run(kinedex, ['analyze', sample, '--backend', 'dry-run', '--case-id', 'ecosystem-kd-001', '--out', kinedexOut]);
        const kdCapture = path.join(kinedexOut, 'ecosystem-kd-001', 'capture.json');
        const kdReportPath = path.join(kinedexOut, 'ecosystem-kd-001', 'vespdex-behavior.json');
        const kdBytes = run(vespdex, [kdCapture]);
        fs.writeFileSync(kdReportPath, kdBytes);
        run(vespdex, ['--validate', kdReportPath]);
        const kdBehavior = JSON.parse(kdBytes);
        assert.equal(kdBehavior.sampleSha256, sha);
        assert.equal(kdBehavior.caseId, 'ecosystem-kd-001');
        const kdInspect = inspect(kdBytes, sha);
        assert.equal(kdInspect.eventCount, kdBehavior.events.length);
        const kdIndicators = JSON.parse(run(banshee, ['behavior', kdReportPath]));
        assert.equal(kdIndicators.sample_sha256, sha);
        assert.equal(kdIndicators.event_count, kdBehavior.events.length);
        result.kinedex_dry_run_events = kdBehavior.events.length;
        result.kinedex_banshee_indicators = kdIndicators.observables.iocs.length;
    }

    console.log(JSON.stringify(result, null, 2));
} finally {
    fs.rmSync(work, { recursive: true, force: true });
}
