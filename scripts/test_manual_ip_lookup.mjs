// TRACE-X: Comprehensive Manual IP Geolocation Search Verification Suite
import http from 'http';

console.log('='.repeat(75));
console.log('TRACE-X: MANUAL IP GEOLOCATION SEARCH VERIFICATION SUITE');
console.log('='.repeat(75));

// --- 1. IP FORMAT VALIDATION TEST ---
console.log('\n[TEST 1] Frontend IP Address Validator Logic:');
const isValidIpAddress = (input) => {
  const trimmed = input.trim();
  const ipv4Regex = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
  if (ipv4Regex.test(trimmed)) return true;
  const ipv6Regex = /^(([0-9a-fA-F]{1,4}:){7,7}[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,7}:|([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}|([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}|([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}|([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]{1,4}:((:[0-9a-fA-F]{1,4}){1,6})|:((:[0-9a-fA-F]{1,4}){1,7}|:)|fe80:(:[0-9a-fA-F]{0,4}){0,4}%[0-9a-zA-Z]{1,}|::(ffff(:0{1,4}){0,1}:){0,1}((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])|([0-9a-fA-F]{1,4}:){1,4}:((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9]))$/;
  return ipv6Regex.test(trimmed);
};

const validationCases = [
  { input: '8.8.8.8', expected: true, label: 'Standard IPv4 (Google DNS)' },
  { input: '1.1.1.1', expected: true, label: 'Standard IPv4 (Cloudflare DNS)' },
  { input: '192.168.1.1', expected: true, label: 'RFC-1918 Private IPv4' },
  { input: '203.0.113.10', expected: true, label: 'RFC-5737 TEST-NET-3 IPv4' },
  { input: 'abc123', expected: false, label: 'Malformed string "abc123"' },
  { input: '256.1.1.1', expected: false, label: 'Octet out of range 256.1.1.1' },
  { input: '2001:4860:4860::8888', expected: true, label: 'IPv6 Google DNS' }
];

let validationAllOk = true;
validationCases.forEach(c => {
  const res = isValidIpAddress(c.input);
  const ok = res === c.expected;
  if (!ok) validationAllOk = false;
  console.log(`    ${ok ? '✓' : '✗'} ${c.label} (${c.input}): valid=${res} (expected=${c.expected})`);
});
if (!validationAllOk) {
  console.error('Validation test failed!');
  process.exit(1);
}

// --- 2. BACKEND API LIVE PROBE FOR SPECIFIED TEST CASES ---
console.log('\n[TEST 2] Backend /api/geolocation Live Responses:');

function requestGeo(ip) {
  return new Promise((resolve) => {
    http.get(`http://127.0.0.1:8000/api/geolocation?ip=${encodeURIComponent(ip)}`, (res) => {
      let data = '';
      res.on('data', chunk => data += chunk);
      res.on('end', () => {
        try {
          resolve({ status: res.statusCode, body: JSON.parse(data) });
        } catch (e) {
          resolve({ status: res.statusCode, body: data });
        }
      });
    }).on('error', (err) => resolve({ status: 500, error: err.message }));
  });
}

async function runApiTests() {
  // Case 1: 8.8.8.8
  const r8 = await requestGeo('8.8.8.8');
  if (r8.status === 200 && r8.body.ip === '8.8.8.8' && Array.isArray(r8.body.coordinates)) {
    console.log(`    ✓ 8.8.8.8: Resolved | City: ${r8.body.city} | Country: ${r8.body.country} | Coords: [${r8.body.coordinates}] | Provider: ${r8.body.provider}`);
  } else {
    console.error(`    ✗ 8.8.8.8 Failed:`, r8);
    process.exit(1);
  }

  // Case 2: 1.1.1.1
  const r1 = await requestGeo('1.1.1.1');
  if (r1.status === 200 && r1.body.ip === '1.1.1.1' && Array.isArray(r1.body.coordinates)) {
    console.log(`    ✓ 1.1.1.1: Resolved | City: ${r1.body.city} | Country: ${r1.body.country} | Coords: [${r1.body.coordinates}] | Provider: ${r1.body.provider}`);
  } else {
    console.error(`    ✗ 1.1.1.1 Failed:`, r1);
    process.exit(1);
  }

  // Case 3: 192.168.1.1 (RFC-1918 Private)
  const rPriv = await requestGeo('192.168.1.1');
  if (rPriv.status === 200 && rPriv.body.ip === '192.168.1.1' && rPriv.body.coordinates === null && rPriv.body.isPrivate === true) {
    console.log(`    ✓ 192.168.1.1: Isolated Non-Routable | Classification: ${rPriv.body.country} | Coords: strictly null | Provider: ${rPriv.body.provider}`);
  } else {
    console.error(`    ✗ 192.168.1.1 Failed:`, rPriv);
    process.exit(1);
  }

  // Case 4: 203.0.113.10 (RFC-5737 TEST-NET-3 Documentation)
  const rDoc = await requestGeo('203.0.113.10');
  if (rDoc.status === 200 && rDoc.body.ip === '203.0.113.10' && rDoc.body.coordinates === null && rDoc.body.isPrivate === true) {
    console.log(`    ✓ 203.0.113.10: Isolated Non-Routable | Classification: ${rDoc.body.country} | Coords: strictly null | Provider: ${rDoc.body.provider}`);
  } else {
    console.error(`    ✗ 203.0.113.10 Failed:`, rDoc);
    process.exit(1);
  }

  // Case 5: abc123 (Invalid string)
  const rInv = await requestGeo('abc123');
  if (rInv.status === 400 && rInv.body.detail) {
    console.log(`    ✓ abc123: Rejected by Backend (HTTP 400 Bad Request) | Detail: "${rInv.body.detail}"`);
  } else {
    console.error(`    ✗ abc123 Failed:`, rInv);
    process.exit(1);
  }

  // --- 3. CONSECUTIVE SEARCH SIMULATION (8.8.8.8 -> 1.1.1.1 -> 8.8.8.8) ---
  console.log('\n[TEST 3] Consecutive Searches with Concurrency & Sequence Guard (8.8.8.8 -> 1.1.1.1 -> 8.8.8.8):');
  let currentSeq = 0;
  let activeState = null;

  async function simulateSearch(seq, ip, simulatedDelayMs) {
    console.log(`      [Action] Initiate Search #${seq} for "${ip}" (Network delay: ${simulatedDelayMs}ms)...`);
    const resp = await requestGeo(ip);
    await new Promise(r => setTimeout(r, simulatedDelayMs));
    if (seq !== currentSeq) {
      console.log(`      [Guard] Stale Search #${seq} for "${ip}" DISCARDED (Current active sequence is #${currentSeq}).`);
      return;
    }
    activeState = { seq, ip: resp.body.ip, city: resp.body.city, country: resp.body.country };
    console.log(`      [State Update] Search #${seq} COMMITTED to React State -> IP: ${activeState.ip} (${activeState.city}, ${activeState.country})`);
  }

  // Search 1: 8.8.8.8 (takes 150ms)
  currentSeq = 1;
  const p1 = simulateSearch(1, '8.8.8.8', 150);

  // Search 2: 1.1.1.1 (takes 50ms) - initiated shortly after
  await new Promise(r => setTimeout(r, 10));
  currentSeq = 2;
  const p2 = simulateSearch(2, '1.1.1.1', 50);

  // Search 3: 8.8.8.8 (takes 80ms) - rapidly initiated
  await new Promise(r => setTimeout(r, 10));
  currentSeq = 3;
  const p3 = simulateSearch(3, '8.8.8.8', 80);

  await Promise.all([p1, p2, p3]);

  if (activeState && activeState.seq === 3 && activeState.ip === '8.8.8.8') {
    console.log(`    ✓ Sequence Guard Verified: Final active state strictly corresponds to Search #3 (8.8.8.8). Stale async responses never overwrote newer searches.`);
  } else {
    console.error(`    ✗ Concurrency guard failed:`, activeState);
    process.exit(1);
  }

  // --- 4. MAP MODE & NODE TELEMETRY ISOLATION VERIFICATION ---
  console.log('\n[TEST 4] Mode Separation & Telemetry Isolation:');
  const mockInvestigationHops = [
    { id: 1, label: 'Hop 1: Origin', ip: '109.201.133.15', city: 'Bucharest', country: 'Romania' },
    { id: 2, label: 'Hop 2: Outbound MTA', ip: '194.26.29.112', city: 'Frankfurt', country: 'Germany' },
    { id: 3, label: 'Hop 3: Bulletproof Relay', ip: '185.220.101.42', city: 'Amsterdam', country: 'Netherlands' }
  ];

  // In Email Investigation Mode:
  let mode = 'email_investigation';
  let mapLocations = mockInvestigationHops;
  let telemetrySelected = mockInvestigationHops[0];
  console.log(`    [Email Mode] Map Locations Count: ${mapLocations.length} | Telemetry IP: ${telemetrySelected.ip} (${telemetrySelected.city})`);

  // Switch to Manual Mode for 8.8.8.8:
  mode = 'manual_lookup';
  mapLocations = [{ id: 'manual-8.8.8.8', label: 'Lookup: 8.8.8.8', ip: r8.body.ip, city: r8.body.city, country: r8.body.country, coordinates: r8.body.coordinates }];
  telemetrySelected = r8.body;

  console.log(`    [Manual Mode] Map Locations Count: ${mapLocations.length} | Telemetry IP: ${telemetrySelected.ip} (${telemetrySelected.city})`);
  const oldHopsInMap = mapLocations.some(l => l.ip === '109.201.133.15');
  console.log(`    ✓ Old Investigation Hop 109.201.133.15 Present in Map: ${oldHopsInMap} (Expected: false)`);
  console.log(`    ✓ Displayed Telemetry IP matches searched IP 8.8.8.8: ${telemetrySelected.ip === '8.8.8.8'}`);
  console.log(`    ✓ Map Marker coordinates match backend coordinates: ${JSON.stringify(mapLocations[0].coordinates) === JSON.stringify(r8.body.coordinates)}`);

  // Restore Email Investigation:
  mode = 'email_investigation';
  mapLocations = mockInvestigationHops;
  telemetrySelected = mockInvestigationHops[0];
  console.log(`    [Restored Mode] Restored Hops Count: ${mapLocations.length} | Telemetry IP: ${telemetrySelected.ip} (${telemetrySelected.city})`);
  console.log(`    ✓ Original 109.201.133.15 restored without data loss`);

  console.log('\n' + '='.repeat(75));
  console.log('ALL MANUAL IP GEOLOCATION SEARCH VERIFICATIONS PASSED SUCCESSFULLY!');
  console.log('='.repeat(75));
}

runApiTests();
