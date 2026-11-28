// TRACE-X Evidence Vault E2E Verification & Multi-Viewport Screenshot Script
import { spawn } from 'child_process';
import http from 'http';
import fs from 'fs';
import path from 'path';

const CHROME_PATH = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe";
const ARTIFACT_DIR = "C:\\Users\\ADHITYA\\.gemini\\antigravity\\brain\\62de18ca-edbb-489d-917c-a7dfc67206cb";
const USER_DATA = path.join(process.env.TEMP || 'C:\\TEMP', 'chrome_cdp_evidence');
const TARGET_URL = "http://localhost:5173/?tab=evidence";

const PROFILES = [
  { name: 'desktop', width: 1440, height: 900, deviceScaleFactor: 1, mobile: false, label: 'Desktop (1440x900)' },
  { name: 'laptop',  width: 1280, height: 800, deviceScaleFactor: 1, mobile: false, label: 'Laptop (1280x800)' },
  { name: 'tablet',  width: 768,  height: 1024, deviceScaleFactor: 2, mobile: true,  label: 'Tablet (iPad 768x1024)' },
  { name: 'mobile',  width: 390,  height: 844,  deviceScaleFactor: 3, mobile: true,  label: 'Mobile (iPhone 14 390x844)' }
];

async function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

function fetchJson(url) {
  return new Promise((resolve, reject) => {
    http.get(url, (res) => {
      let data = '';
      res.on('data', chunk => data += chunk);
      res.on('end', () => {
        try {
          resolve(JSON.parse(data));
        } catch (e) {
          reject(e);
        }
      });
    }).on('error', reject);
  });
}

async function main() {
  console.log('='.repeat(70));
  console.log('TRACE-X EVIDENCE VAULT E2E MULTI-VIEWPORT VERIFICATION');
  console.log('='.repeat(70));

  console.log('[1] Spawning Chrome headless with CDP port 9222...');
  const chromeProc = spawn(CHROME_PATH, [
    '--headless=new',
    '--remote-debugging-port=9222',
    '--disable-gpu',
    `--user-data-dir=${USER_DATA}`,
    'about:blank'
  ], { detached: false });

  let targetWsUrl = null;
  for (let i = 0; i < 30; i++) {
    await sleep(500);
    try {
      const tabs = await fetchJson('http://127.0.0.1:9222/json/list');
      if (tabs && tabs.length > 0) {
        targetWsUrl = tabs[0].webSocketDebuggerUrl;
        break;
      }
    } catch {}
  }

  if (!targetWsUrl) {
    console.error('Failed to connect to Chrome CDP.');
    chromeProc.kill();
    process.exit(1);
  }

  console.log(`[2] Connected to Chrome CDP: ${targetWsUrl}`);
  const ws = new WebSocket(targetWsUrl);

  let idCounter = 1;
  const pendingRequests = new Map();

  ws.onmessage = (event) => {
    const msg = JSON.parse(event.data);
    if (msg.id && pendingRequests.has(msg.id)) {
      const { resolve, reject } = pendingRequests.get(msg.id);
      pendingRequests.delete(msg.id);
      if (msg.error) reject(msg.error);
      else resolve(msg.result);
    }
  };

  await new Promise(resolve => ws.onopen = resolve);

  function sendCommand(method, params = {}) {
    return new Promise((resolve, reject) => {
      const id = idCounter++;
      pendingRequests.set(id, { resolve, reject });
      ws.send(JSON.stringify({ id, method, params }));
    });
  }

  await sendCommand('Page.enable');
  await sendCommand('Runtime.enable');

  console.log(`[3] Navigating to ${TARGET_URL}...`);
  await sendCommand('Page.navigate', { url: TARGET_URL });
  await sleep(3500);

  // 1. Capture Multi-Viewport Screenshots of Vault View
  for (const prof of PROFILES) {
    console.log(`[4] Setting viewport: ${prof.label}`);
    await sendCommand('Emulation.setDeviceMetricsOverride', {
      width: prof.width,
      height: prof.height,
      deviceScaleFactor: prof.deviceScaleFactor,
      mobile: prof.mobile
    });
    await sleep(1000);

    const shot = await sendCommand('Page.captureScreenshot', { format: 'png' });
    const filePath = path.join(ARTIFACT_DIR, `evidence_vault_${prof.name}.png`);
    fs.writeFileSync(filePath, Buffer.from(shot.data, 'base64'));
    console.log(`  ✓ Saved: evidence_vault_${prof.name}.png (${(shot.data.length / 1024).toFixed(1)} KB)`);
  }

  // Reset to Desktop for interaction tests
  await sendCommand('Emulation.setDeviceMetricsOverride', {
    width: 1440,
    height: 900,
    deviceScaleFactor: 1,
    mobile: false
  });
  await sleep(500);

  // 2. Open Deposit Evidence Modal and screenshot
  console.log('[5] Opening Deposit Evidence modal...');
  await sendCommand('Runtime.evaluate', {
    expression: `
      (() => {
        const btns = Array.from(document.querySelectorAll('button'));
        const depositBtn = btns.find(b => b.textContent && b.textContent.includes('Deposit Evidence'));
        if (depositBtn) { depositBtn.click(); return 'clicked'; }
        return 'not_found';
      })()
    `
  });
  await sleep(1200);

  const depositModalShot = await sendCommand('Page.captureScreenshot', { format: 'png' });
  fs.writeFileSync(path.join(ARTIFACT_DIR, `evidence_vault_deposit_modal.png`), Buffer.from(depositModalShot.data, 'base64'));
  console.log(`  ✓ Saved: evidence_vault_deposit_modal.png`);

  // Close modal
  await sendCommand('Runtime.evaluate', {
    expression: `
      (() => {
        const btns = Array.from(document.querySelectorAll('button'));
        const cancelBtn = btns.find(b => b.textContent && b.textContent.trim() === 'Cancel');
        if (cancelBtn) { cancelBtn.click(); return 'closed'; }
        return 'not_found';
      })()
    `
  });
  await sleep(800);

  // 3. Open Custody Audit Trail modal and screenshot
  console.log('[6] Opening Custody Audit Trail modal...');
  await sendCommand('Runtime.evaluate', {
    expression: `
      (() => {
        const btns = Array.from(document.querySelectorAll('button'));
        const auditBtn = btns.find(b => b.textContent && b.textContent.includes('Custody Audit Trail'));
        if (auditBtn) { auditBtn.click(); return 'clicked'; }
        return 'not_found';
      })()
    `
  });
  await sleep(2000);

  const auditModalShot = await sendCommand('Page.captureScreenshot', { format: 'png' });
  fs.writeFileSync(path.join(ARTIFACT_DIR, `evidence_vault_audit_modal.png`), Buffer.from(auditModalShot.data, 'base64'));
  console.log(`  ✓ Saved: evidence_vault_audit_modal.png`);

  // Expand first log item metadata
  await sendCommand('Runtime.evaluate', {
    expression: `
      (() => {
        const btns = Array.from(document.querySelectorAll('button'));
        const metaBtn = btns.find(b => b.textContent && b.textContent.includes('View Metadata'));
        if (metaBtn) { metaBtn.click(); return 'metadata_expanded'; }
        return 'not_found';
      })()
    `
  });
  await sleep(800);

  const auditExpandedShot = await sendCommand('Page.captureScreenshot', { format: 'png' });
  fs.writeFileSync(path.join(ARTIFACT_DIR, `evidence_vault_audit_expanded.png`), Buffer.from(auditExpandedShot.data, 'base64'));
  console.log(`  ✓ Saved: evidence_vault_audit_expanded.png`);

  // Close audit modal
  await sendCommand('Runtime.evaluate', {
    expression: `
      (() => {
        const closeBtn = document.querySelector('button[title="Close modal"]');
        if (closeBtn) { closeBtn.click(); return 'closed'; }
        return 'not_found';
      })()
    `
  });
  await sleep(800);

  // 4. Click "Verify" on first row and screenshot verification banner
  console.log('[7] Triggering live integrity verification on table item...');
  const verifyClickRes = await sendCommand('Runtime.evaluate', {
    expression: `
      (() => {
        const btns = Array.from(document.querySelectorAll('button'));
        const verifyBtn = btns.find(b => b.textContent && b.textContent.trim() === 'Verify');
        if (verifyBtn) { verifyBtn.click(); return 'clicked'; }
        return 'not_found';
      })()
    `
  });
  console.log('  Verify click result:', verifyClickRes.result?.value);
  await sleep(3000);

  const verifiedBannerShot = await sendCommand('Page.captureScreenshot', { format: 'png' });
  fs.writeFileSync(path.join(ARTIFACT_DIR, `evidence_vault_verified_banner.png`), Buffer.from(verifiedBannerShot.data, 'base64'));
  console.log(`  ✓ Saved: evidence_vault_verified_banner.png`);

  // 5. Test search filter in table
  console.log('[8] Testing search filtering for "tampered"...');
  await sendCommand('Runtime.evaluate', {
    expression: `
      (() => {
        const input = document.querySelector('input[placeholder*="Search evidence"]');
        if (input) {
          input.value = 'tampered';
          input.dispatchEvent(new Event('input', { bubbles: true }));
          return 'searched';
        }
        return 'not_found';
      })()
    `
  });
  await sleep(1500);

  // Click verify on the tampered row if present
  await sendCommand('Runtime.evaluate', {
    expression: `
      (() => {
        const btns = Array.from(document.querySelectorAll('button'));
        const verifyBtn = btns.find(b => b.textContent && b.textContent.trim() === 'Verify');
        if (verifyBtn) { verifyBtn.click(); return 'clicked'; }
        return 'not_found';
      })()
    `
  });
  await sleep(2500);

  const tamperedShot = await sendCommand('Page.captureScreenshot', { format: 'png' });
  fs.writeFileSync(path.join(ARTIFACT_DIR, `evidence_vault_tampered_banner.png`), Buffer.from(tamperedShot.data, 'base64'));
  console.log(`  ✓ Saved: evidence_vault_tampered_banner.png`);

  console.log('='.repeat(70));
  console.log('ALL E2E VERIFICATION SCREENSHOTS CAPTURED SUCCESSFULLY!');
  console.log('='.repeat(70));

  ws.close();
  chromeProc.kill();
  process.exit(0);
}

main().catch(err => {
  console.error('Fatal test error:', err);
  process.exit(1);
});
