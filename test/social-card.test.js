import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const root = new URL('../', import.meta.url);
const html = readFileSync(new URL('index.html', root), 'utf8');
const preview = 'docs/og-preview.png';
const imageUrl = 'https://aariv.xyz/supplyguard/' + preview;

function metaContent(kind, name) {
  const tag = html.match(new RegExp(`<meta\\b(?=[^>]*\\b${kind}="${name}")[^>]*>`, 'i'));
  const content = tag && tag[0].match(/\bcontent="([^"]+)"/i);
  return content && content[1];
}

test('social preview card points at the committed 1200x630 PNG', () => {
  assert.equal(metaContent('property', 'og:image'), imageUrl);
  assert.equal(metaContent('name', 'twitter:image'), imageUrl);
  assert.equal(metaContent('name', 'twitter:card'), 'summary_large_image');
  assert.equal(metaContent('property', 'og:image:width'), '1200');
  assert.equal(metaContent('property', 'og:image:height'), '630');
  // Pages publishes the repository root, so the URL path is the committed file path.
  assert.equal(new URL(imageUrl).pathname, '/supplyguard/' + preview);

  const png = readFileSync(new URL(preview, root));
  assert.ok(png.length > 1000, 'preview image is present and not a stub');
  assert.deepEqual([...png.subarray(0, 8)], [137, 80, 78, 71, 13, 10, 26, 10], 'png signature');
  assert.equal(png.toString('ascii', 12, 16), 'IHDR', 'first chunk is IHDR');
  assert.equal(png.readUInt32BE(16), 1200, 'width');
  assert.equal(png.readUInt32BE(20), 630, 'height');
  assert.equal(png.toString('ascii', png.length - 8, png.length - 4), 'IEND', 'png is complete');
});
