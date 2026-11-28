// TRACE-X IOC Export Modal Responsive Verification Script
import { spawn } from 'child_process';
import http from 'http';
import fs from 'fs';
import path from 'path';

const CHROME_PATH = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe";
const ARTIFACT_DIR = "C:\\Users\\ADHITYA\\.gemini\\antigravity\\brain\\62de18ca-edbb-489d-917c-a7dfc67206cb";
const USER_DATA = path.join(process.env.TEMP || 'C:\\TEMP', 'chrome_cdp_responsive');
const TARGET_URL = "http://localhost:5173/";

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
  console.log('TRACE-X IOC EXPORT MODAL MULTI-VIEWPORT RESPONSIVENESS TEST');
  console.log('='.repeat(70));

  // Spawn Chrome
  console.log('[1] Spawning Chrome headless with CDP port 9222...');
  const chromeProc = spawn(CHROME_PATH, [
    '--headless=new',
    '--remote-debugging-port=9222',
    '--disable-gpu',
    `--user-data-dir=${USER_DATA}`,
    'about:blank'
  ], { detached: false });

  // Wait for port 9222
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

  console.log(`[2] Connected to Chrome CDP via WebSocket`);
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

  // Enable Page and Runtime
  await sendCommand('Page.enable');
  await sendCommand('Runtime.enable');

  console.log(`[3] Navigating to ${TARGET_URL}...`);
  await sendCommand('Page.navigate', { url: TARGET_URL });
  await sleep(2000);

  // Step A: Check if on Landing Page and click View Demo / Demo Case
  console.log('[4] Navigating into Investigation Results View...');
  await sendCommand('Runtime.evaluate', {
    expression: `(() => {
      const buttons = Array.from(document.querySelectorAll('button'));
      const demoBtn = buttons.find(b => b.textContent && (b.textContent.includes('Demo Case') || b.textContent.includes('View Demo')));
      if (demoBtn) {
        demoBtn.click();
        return 'demo_clicked';
      }
      return 'already_on_app';
    })()`
  });

  await sleep(2000);

  // Step B: Click 'Export IOCs' button to open modal
  console.log('[5] Clicking Export IOCs button...');
  const clickRes = await sendCommand('Runtime.evaluate', {
    expression: `(() => {
      const buttons = Array.from(document.querySelectorAll('button'));
      const btn = buttons.find(b => b.textContent && b.textContent.includes('Export IOCs'));
      if (btn) {
        btn.click();
        return true;
      }
      return false;
    })()`
  });

  console.log(`    Export IOCs button clicked: ${clickRes.result.value}`);

  // Wait for modal to render
  let modalFound = false;
  for (let i = 0; i < 20; i++) {
    await sleep(400);
    const evalRes = await sendCommand('Runtime.evaluate', {
      expression: `Boolean(Array.from(document.querySelectorAll('h2')).some(h => h.textContent && h.textContent.includes('IOC Threat Intelligence Export')))`
    });
    if (evalRes.result && evalRes.result.value === true) {
      modalFound = true;
      break;
    }
  }

  if (!modalFound) {
    console.error('IOC Export modal was not detected on the page after clicking button!');
    chromeProc.kill();
    process.exit(1);
  }

  console.log('    ✓ IOC Export Modal opened successfully!');

  // Test each viewport profile
  console.log('\n[6] Measuring & Verifying Layout Responsiveness Across Device Profiles:');
  
  for (const profile of PROFILES) {
    console.log(`\n--- Profile: ${profile.label} ---`);

    // Override Device Metrics
    await sendCommand('Emulation.setDeviceMetricsOverride', {
      width: profile.width,
      height: profile.height,
      deviceScaleFactor: profile.deviceScaleFactor,
      mobile: profile.mobile
    });

    await sleep(700); // Allow styles to re-calculate

    // Measure layout metrics
    const metricsRes = await sendCommand('Runtime.evaluate', {
      returnByValue: true,
      expression: `(() => {
        const modalOverlay = document.querySelector('.fixed.inset-0.z-50');
        const modalCard = modalOverlay ? modalOverlay.querySelector('.relative.w-full') : null;
        const table = modalCard ? modalCard.querySelector('table') : null;
        const tableScroll = table ? table.parentElement : null;
        const searchInput = modalCard ? modalCard.querySelector('input[type="text"]') : null;
        const exportButtons = modalCard ? modalCard.querySelectorAll('button[title*="Download"]') : [];

        const viewportW = window.innerWidth;
        const viewportH = window.innerHeight;

        const cardRect = modalCard ? modalCard.getBoundingClientRect() : null;
        const tableRect = table ? table.getBoundingClientRect() : null;
        const tableScrollRect = tableScroll ? tableScroll.getBoundingClientRect() : null;

        const fitsWidth = cardRect ? (cardRect.width <= viewportW) : false;
        const fitsHeight = cardRect ? (cardRect.height <= viewportH) : false;
        const cardMarginX = cardRect ? (viewportW - cardRect.width) / 2 : 0;
        const cardMarginY = cardRect ? (viewportH - cardRect.height) / 2 : 0;
        const hasHorizontalTableScroll = tableScroll ? (tableScroll.scrollWidth > tableScroll.clientWidth) : false;

        return {
          viewportW,
          viewportH,
          cardW: cardRect ? Math.round(cardRect.width) : 0,
          cardH: cardRect ? Math.round(cardRect.height) : 0,
          fitsWidth,
          fitsHeight,
          cardMarginX: Math.round(cardMarginX),
          cardMarginY: Math.round(cardMarginY),
          hasHorizontalTableScroll,
          exportButtonCount: exportButtons.length,
          searchVisible: Boolean(searchInput && searchInput.offsetWidth > 0)
        };
      })()`
    });

    const m = metricsRes.result.value;
    console.log(`    Viewport: ${m.viewportW}x${m.viewportH}`);
    console.log(`    Modal Card: ${m.cardW}x${m.cardH}`);
    console.log(`    Fits Width: ${m.fitsWidth ? '✓ YES' : '✗ NO'} (Margin X: ${m.cardMarginX}px)`);
    console.log(`    Fits Height: ${m.fitsHeight ? '✓ YES' : '✗ NO'} (Margin Y: ${m.cardMarginY}px)`);
    console.log(`    Contained Horizontal Table Scroll: ${m.hasHorizontalTableScroll ? 'Active (protected against blow-out)' : 'Not needed (fits comfortably)'}`);
    console.log(`    Export Buttons Active: ${m.exportButtonCount} buttons rendered`);
    console.log(`    Search Accessible: ${m.searchVisible ? '✓ YES' : '✗ NO'}`);

    if (!m.fitsWidth || !m.fitsHeight) {
      console.error(`    ✗ Layout error: Modal card exceeds viewport bounds!`);
      chromeProc.kill();
      process.exit(1);
    }

    // Capture screenshot
    const shotRes = await sendCommand('Page.captureScreenshot', { format: 'png' });
    const imgBuffer = Buffer.from(shotRes.data, 'base64');
    const outPath = path.join(ARTIFACT_DIR, `ioc_responsive_${profile.name}.png`);
    fs.writeFileSync(outPath, imgBuffer);
    console.log(`    ✓ Saved Screenshot: ioc_responsive_${profile.name}.png (${imgBuffer.length} bytes)`);
  }

  console.log('\n' + '='.repeat(70));
  console.log('ALL RESPONSIVE VIEWPORT TESTS PASSED PERFECTLY!');
  console.log('='.repeat(70));

  ws.close();
  chromeProc.kill();
  process.exit(0);
}

main().catch(err => {
  console.error('Test execution failed:', err);
  process.exit(1);
});
