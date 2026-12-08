import { utimesSync, writeFileSync } from 'node:fs'
import { test, expect } from './fixtures'

// Upload and permission-mode specs (Tier 1). Each folder mode has distinct
// affordances: read-only shows a listing but no dropzone; write/read-all shows
// uploads to everyone; write/read-own shows only the recipient's own uploads
// (badged); a dropzone accepts uploads but never reveals its contents. The
// ModeBanner explains each, and uploads stream through the real gateway/proxy.

const file = { name: 'bericht.txt', mimeType: 'text/plain', buffer: Buffer.from('inhalt') }

async function upload(page: import('@playwright/test').Page) {
  await page.locator('input[type="file"]').setInputFiles(file)
}

test.describe('Upload and permission modes', () => {
  test('read-only: a listing but no upload affordance', async ({ authed }) => {
    await authed.getByRole('button', { name: 'Ordner öffnen: NurLesen' }).click()
    await expect(authed.getByRole('note')).toContainText('Nur Lesen')
    await expect(authed.getByRole('list', { name: 'Ordnerinhalt' }).getByText('Liste.csv')).toBeVisible()
    await expect(authed.getByText('Dateien hier ablegen oder klicken zum Hochladen')).toHaveCount(0)
  })

  test('write/read-all: an upload appears in the shared listing', async ({ authed }) => {
    await authed.getByRole('button', { name: 'Ordner öffnen: Projekt' }).click()
    await expect(authed.getByRole('note')).toContainText('Lesen & Hochladen')
    await upload(authed)
    await expect(
      authed.getByRole('list', { name: 'Ordnerinhalt' }).getByText('bericht.txt'),
    ).toBeVisible()
  })

  test('write/read-own: only the own upload is shown, badged', async ({ authed }) => {
    await authed.getByRole('button', { name: 'Ordner öffnen: MeineUploads' }).click()
    await expect(authed.getByRole('note')).toContainText('Hochladen / Eigene lesen')
    await expect(authed.getByText('Dieser Ordner ist leer.')).toBeVisible()

    await upload(authed)
    const contents = authed.getByRole('list', { name: 'Ordnerinhalt' })
    await expect(contents.getByText('bericht.txt')).toBeVisible()
    await expect(contents.getByText('Ihr Upload')).toBeVisible()
  })

  test('upload: sends the file\'s modification date', async ({ authed }, testInfo) => {
    // A file on disk, so the browser reports its real mtime as File.lastModified.
    const path = testInfo.outputPath('alt.txt')
    writeFileSync(path, 'inhalt')
    const mtime = new Date('2020-01-01T00:00:00Z')
    utimesSync(path, mtime, mtime)

    await authed.getByRole('button', { name: 'Ordner öffnen: Projekt' }).click()
    const request = authed.waitForRequest((r) => r.url().includes('/upload'))
    await authed.locator('input[type="file"]').setInputFiles(path)
    expect((await request).headers()['x-atrium-mtime']).toBe('1577836800')
  })

  test('oversize file: rejected client-side, naming the limit', async ({ authed }) => {
    // MAX_UPLOAD_SIZE (1 KB here) reaches the shell as window.__ATRIUM__, so the
    // dropzone rejects the file itself and nothing is transferred or stored.
    await authed.getByRole('button', { name: 'Ordner öffnen: Projekt' }).click()
    await authed.locator('input[type="file"]').setInputFiles({
      name: 'gross.bin',
      mimeType: 'application/octet-stream',
      buffer: Buffer.alloc(2048),
    })

    await expect(
      authed.getByText('«gross.bin» überschreitet die maximale Grösse von 1 KB'),
    ).toBeVisible()
    await expect(
      authed.getByRole('list', { name: 'Ordnerinhalt' }).getByText('gross.bin'),
    ).toHaveCount(0)
  })

  // The status is mocked: reaching the real transfer limit takes a throttled
  // upload and would be flaky. The Go tests cover how the core picks it.
  for (const status of [408, 504]) {
    test(`upload over the time limit (${status}): says so`, async ({ authed }) => {
      await authed.route('**/api/shares/*/upload*', (route) => route.fulfill({ status }))
      await authed.getByRole('button', { name: 'Ordner öffnen: Projekt' }).click()
      await upload(authed)
      await expect(
        authed.getByText('«bericht.txt» konnte nicht in der erlaubten Zeit hochgeladen werden'),
      ).toBeVisible()
    })
  }

  test('dropzone: upload accepted, contents never listed', async ({ authed }) => {
    await authed.getByRole('button', { name: 'Ordner öffnen: Briefkasten' }).click()
    await expect(authed.getByRole('note')).toContainText('Dropzone')
    // A dropzone is not browsable: no listing is rendered.
    await expect(authed.getByRole('list', { name: 'Ordnerinhalt' })).toHaveCount(0)

    await upload(authed)
    await expect(authed.getByText('«bericht.txt» hochgeladen')).toBeVisible()
  })
})
