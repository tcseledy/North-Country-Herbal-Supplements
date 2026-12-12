'use strict';
const fs = require('node:fs');
const path = require('node:path');
const taxMap = new Map();
const taxFiles = fs.readdirSync(__dirname).filter(file => /^TAXRATES_ZIP5_.*\.csv$/.test(file));

console.log(`Found ${taxFiles.length} tax file(s). Loading...`);

for (const filename of taxFiles) {
  const lines = fs.readFileSync(path.join(__dirname, filename), 'utf8').replace(/^\uFEFF/, '').trim().split(/\r?\n/);
  const headers = lines.shift().split(',').map(v => v.trim());
  const positions = ['ZipCode', 'State', 'TaxRegionName', 'EstimatedCombinedRate'].map(name => headers.indexOf(name));
  if (positions.includes(-1)) throw new Error('Invalid tax dataset headers.');
  for (const line of lines) {
    if (!line.trim()) continue;
    const [code, state, region, rate] = positions.map(i => line.split(',')[i]?.trim());
    const combinedRate = Number(rate);
    if (!/^\d{5}$/.test(code) || !/^[A-Z]{2}$/.test(state) || !rate || !Number.isFinite(combinedRate) || combinedRate < 0 || combinedRate > 1) throw new Error('Invalid tax dataset row.');
    taxMap.set(code, {state, region, combinedRate});
  }
}
if (!taxMap.size) throw new Error('Tax dataset is missing.');
console.log(`Tax map ready: ${taxMap.size} ZIP codes indexed.`);
module.exports = taxMap;
