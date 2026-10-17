// Drive the installer UI and capture the four pages in docs/screenshots.
//
// Called by scripts/screenshots.sh, which is where the staging is explained. This half
// only clicks: every page it photographs is the real UI, served by the real binary,
// rendering the real catalog.

const PLAYWRIGHT = process.env.PLAYWRIGHT;
const CHROMIUM = process.env.CHROMIUM;
const PORT = process.env.PORT;
const OUT = process.env.OUT;

const pw = await import(PLAYWRIGHT);
const { chromium } = pw.default ?? pw;

const browser = await chromium.launch({ executablePath: CHROMIUM });
const page = await browser.newPage({
  // Wide enough for the two-column catalog, short enough that a README renders it at a
  // readable size. The rail is fixed, so the proportions hold at other widths.
  viewport: { width: 1280, height: 860 },
  colorScheme: 'dark',
  deviceScaleFactor: 1,
});

const shot = async (name) => {
  await page.waitForTimeout(400);
  await page.screenshot({ path: `${OUT}/${name}.png` });
  console.log('wrote', name);
};

// The disk list stamps the wall-clock time it was read -- "checked at 14:07:22 -- 3
// disks attached" -- so every capture of that page would otherwise differ from the last
// one by a few pixels, and the images could never be regenerated to match what is
// committed. The clock is pinned here, in the driver, rather than given the page a
// switch for it: what is photographed has to be the real UI.
await page.addInitScript(() => {
  Date.prototype.toTimeString = () => '09:41:00 GMT+0000 (Coordinated Universal Time)';
});

await page.goto(`http://127.0.0.1:${PORT}/`, { waitUntil: 'networkidle' });

// 1. Disk. Three staged devices: two removable, one fixed, sorted removable-first and
//    smallest-first because the stick someone just plugged in is almost always both.
await page.waitForSelector('#disks button, #disks label, #disks [role=radio]', { timeout: 15000 });
await shot('01-choose-disk');

await page.locator('#disks').locator('button, label, [role=radio]').first().click();
await page.waitForTimeout(250);
await page.locator('button.primary[data-next=systems]').click();

// 2. Systems. The whole catalog, grouped by initramfs family.
await page.waitForSelector('button.os', { timeout: 15000 });
await shot('02-choose-systems');

// Three systems spanning three families, so the later steps have something to show.
for (const name of ['Ubuntu 26.04.1 LTS', 'Fedora Workstation', 'Kali Linux']) {
  const card = page.locator('button.os', { hasText: name }).first();
  if (await card.count()) {
    await card.click();
    await page.waitForTimeout(120);
  }
}
await page.locator('button.primary[data-next=encryption]').click();

// 3. Encryption. One system given its own container and the rest sharing, so the row
//    choices differ, and the duress passphrase turned on.
await page.waitForSelector('#encryption-rows', { timeout: 15000 });
await page.waitForTimeout(400);
const own = page.locator('#encryption-rows button', { hasText: 'Its own' }).first();
if (await own.count()) await own.click().catch(() => {});
await page.waitForTimeout(200);
const duressLabel = page.locator('label:has(#include-duress)').first();
if (await duressLabel.count()) {
  await duressLabel.click().catch(() => {});
} else {
  await page.locator('#include-duress').click({ force: true }).catch(() => {});
}
await page.waitForTimeout(350);
await shot('03-encryption');
await page.locator('button.primary[data-next=passphrases]').click();

// 4. Passphrases, then review. All different: the UI refuses repeats, because
//    unlocking tries every slot and takes the first that opens, so a repeated
//    passphrase would open the wrong volume.
await page.waitForSelector('#passphrase-rows', { timeout: 15000 });
await page.waitForTimeout(300);
const words = [
  'correct horse battery staple',
  'reluctant harbor pencil drift',
  'velvet anchor meadow ninety',
  'copper lantern quiet harvest',
  'tangible orbit walnut cadence',
];
const fields = page.locator('#passphrase-rows input');
const n = await fields.count();
for (let i = 0; i < n; i++) {
  await fields.nth(i).fill(words[i % words.length] + (i >= words.length ? ` ${i}` : ''));
}
await page.waitForTimeout(250);

const toReview = page.locator('button.primary[data-next=review]');
if (!(await toReview.isEnabled())) {
  throw new Error('the review step stayed disabled; the passphrase rules may have changed');
}
await toReview.click();
await page.waitForSelector('#summary', { timeout: 15000 });
await shot('04-review');

await browser.close();
