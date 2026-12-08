/**
 * Real-browser acceptance of the administration page.
 *
 * The suite runs twice: once against the control plane that hosts the compiled
 * page, and once against the development server that proxies the API. A failed
 * interaction fails the process; a successful frontend build is not enough.
 */
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createServer } from 'node:net'
import { createServer as createHttpServer } from 'node:http'
import { fileURLToPath } from 'node:url'
import { setTimeout as delay } from 'node:timers/promises'
import { chromium } from 'playwright'

const repositoryRoot = fileURLToPath(new URL('../..', import.meta.url))
const webRoot = fileURLToPath(new URL('..', import.meta.url))
const accountName = process.env.TEST_ADMIN_ACCOUNT ?? 'admin'
const password = process.env.TEST_ADMIN_PASSWORD
const gatewayBinary = process.env.GATEWAY_BINARY
const mainSessionTtlMs = 60_000
const expirySessionTtlMs = 2_000

if (!password || !gatewayBinary) {
  throw new Error('GATEWAY_BINARY and TEST_ADMIN_PASSWORD are required')
}

async function freePort() {
  const server = createServer()
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', resolve)
  })
  const { port } = server.address()
  await new Promise((resolve) => server.close(resolve))
  return port
}

function spawnLogged(command, args, options) {
  const child = spawn(command, args, { ...options, stdio: ['ignore', 'pipe', 'pipe'] })
  child.stdout.setEncoding('utf8')
  child.stderr.setEncoding('utf8')
  child.output = ''
  const collect = (chunk) => {
    child.output += chunk
  }
  child.stdout.on('data', collect)
  child.stderr.on('data', collect)
  return child
}

async function waitFor(predicate, description, timeoutMs = 20_000) {
  const deadline = Date.now() + timeoutMs
  let lastError
  while (Date.now() < deadline) {
    try {
      if (await predicate()) return
    } catch (error) {
      lastError = error
    }
    await delay(50)
  }
  throw new Error(`${description}${lastError ? `: ${lastError}` : ''}`)
}

async function startGateway({ name, directory, sessionTtlMs }) {
  const dataPort = await freePort()
  const adminPort = await freePort()
  const env = {
    ...process.env,
    TOKENSTREAM_DATA_LISTEN_ADDR: `127.0.0.1:${dataPort}`,
    TOKENSTREAM_ADMIN_LISTEN_ADDR: `127.0.0.1:${adminPort}`,
    TOKENSTREAM_DATABASE_URL: `sqlite://${join(directory, `${name}.db`)}`,
    TOKENSTREAM_MASTER_KEY: '11'.repeat(32),
    TOKENSTREAM_ADMIN_PASSWORD_HASH: process.env.TEST_ADMIN_HASH,
    TOKENSTREAM_ADMIN_PASSWORD: password,
    TOKENSTREAM_DEVELOPMENT_MODE: 'true',
    TOKENSTREAM_ADMIN_SESSION_TTL_MS: String(sessionTtlMs),
    TOKENSTREAM_UPSTREAM_CONNECT_TIMEOUT_MS: '5000',
    TOKENSTREAM_UPSTREAM_HEADER_TIMEOUT_MS: '30000',
    TOKENSTREAM_STREAM_IDLE_TIMEOUT_MS: '60000',
    TOKENSTREAM_SHUTDOWN_DRAIN_TIMEOUT_MS: '150',
    TOKENSTREAM_LOG_FLUSH_TIMEOUT_MS: '1000',
    TOKENSTREAM_DATABASE_MAX_CONNECTIONS: '4',
    TOKENSTREAM_MAX_PROXY_CONNECTIONS: '8',
    TOKENSTREAM_HTTP_BUFFER_BYTES: '65536',
    TOKENSTREAM_WEBSOCKET_MAX_FRAME_BYTES: '65536',
    TOKENSTREAM_WEBSOCKET_MAX_MESSAGE_BYTES: '65536',
    TOKENSTREAM_WEBSOCKET_QUEUE_CAPACITY: '4',
    TOKENSTREAM_LOG_QUEUE_CAPACITY: '128',
    TOKENSTREAM_LOG_BATCH_SIZE: '16',
    TOKENSTREAM_LOG_BATCH_INTERVAL_MS: '10',
  }
  const processHandle = spawnLogged(gatewayBinary, [], { env, cwd: repositoryRoot })
  const deadline = Date.now() + 20_000
  while (Date.now() < deadline) {
    if (processHandle.exitCode !== null) {
      throw new Error(`gateway ${name} exited:\n${processHandle.output}`)
    }
    try {
      if ((await fetch(`http://127.0.0.1:${adminPort}/healthz`)).ok) {
        return { processHandle, dataPort, adminPort }
      }
    } catch {
      // The listener is not bound yet.
    }
    await delay(50)
  }
  throw new Error(`gateway ${name} did not listen\n${processHandle.output}`)
}

async function startVite(adminPort) {
  const port = await freePort()
  const child = spawnLogged(join(webRoot, 'node_modules', '.bin', 'vite'), [
    '--host',
    '127.0.0.1',
    '--port',
    String(port),
    '--strictPort',
  ], {
    cwd: webRoot,
    env: {
      ...process.env,
      TOKENSTREAM_ADMIN_PROXY_TARGET: `http://127.0.0.1:${adminPort}`,
    },
  })
  const deadline = Date.now() + 20_000
  while (Date.now() < deadline) {
    if (child.exitCode !== null) throw new Error(`development server exited:\n${child.output}`)
    try {
      if ((await fetch(`http://127.0.0.1:${port}/`)).ok) return { child, port }
    } catch {
      // The development server is not bound yet.
    }
    await delay(50)
  }
  throw new Error(`development server did not listen\n${child.output}`)
}

function stop(child) {
  if (!child || child.exitCode !== null) return Promise.resolve()
  child.kill('SIGTERM')
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      child.kill('SIGKILL')
      resolve()
    }, 3_000)
    child.once('exit', () => {
      clearTimeout(timer)
      resolve()
    })
  })
}

function attachAdminCacheGuard(page) {
  const failures = []
  page.on('response', (response) => {
    const path = new URL(response.url()).pathname
    if (!path.startsWith('/admin/api/')) return
    const policy = response.headers()['cache-control']
    if (policy !== 'no-store') {
      failures.push(`${path} cache-control=${policy ?? '<missing>'}`)
    }
  })
  return () => {
    assert.deepEqual(failures, [], 'administration API responses must forbid storage')
  }
}

async function storedCredentialTraces(page, credential) {
  return page.evaluate((value) => {
    const local = JSON.stringify({ ...localStorage })
    const session = JSON.stringify({ ...sessionStorage })
    return {
      local: local.includes(value),
      session: session.includes(value),
    }
  }, credential)
}

async function signIn(page, origin) {
  await page.goto(origin, { waitUntil: 'networkidle' })
  await assert.equal(await page.getByRole('heading', { name: 'Sign in' }).count(), 1)
  await page.getByLabel('Account').fill(accountName)
  await page.getByLabel('Password').fill(password)
  await page.getByRole('button', { name: 'Sign in' }).click()
  await page.getByRole('heading', { name: 'Credentials' }).waitFor()
}

/** The upstream model every provider in the suite allows. */
const UPSTREAM_MODEL = 'browser-model'

/**
 * Creates a provider and its allowed models from the provider dialog.
 *
 * `models` is a list of `[upstream model, cost ratio]`; the dialog starts with
 * one row and gains one per extra model.
 */
async function createProvider(page, name, models = [[UPSTREAM_MODEL, '2.5']]) {
  await page.getByRole('button', { name: 'Providers' }).click()
  await page.getByRole('button', { name: 'New provider' }).click()
  const dialog = page.getByRole('dialog', { name: 'Add provider' })
  await dialog.getByPlaceholder('primary-openai').fill(name)
  await dialog.getByPlaceholder('https://api.example.com').fill('https://api.example.com')
  await dialog.getByLabel('Upstream API key').fill('upstream-secret')
  for (const [index, [model, ratio]] of models.entries()) {
    if (index > 0) await dialog.getByRole('button', { name: 'Add model' }).click()
    await dialog.getByLabel(`Upstream model ${index + 1}`).fill(model)
    await dialog.getByLabel(`Cost ratio ${index + 1}`).fill(ratio)
  }
  if (models.length > 1) {
    const received = []
    const server = createHttpServer(async (request, response) => {
      let body = ''
      for await (const chunk of request) body += chunk
      const model = JSON.parse(body).model
      received.push([request.url, model])
      const validKey = request.headers.authorization === 'Bearer upstream-secret'
      const status = validKey ? (model === UPSTREAM_MODEL ? 200 : 403) : 401
      response.writeHead(status, { 'content-type': 'application/json' })
      response.end(JSON.stringify(status === 200 ? { choices: [{ message: { content: 'OK' } }] } : {}))
    })
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
    try {
      const endpoint = dialog.getByPlaceholder('https://api.example.com')
      await endpoint.fill(`http://127.0.0.1:${server.address().port}`)
      await dialog.getByRole('button', { name: 'Test models' }).click()
      await dialog.getByText(`${UPSTREAM_MODEL} · Passed`, { exact: false }).waitFor()
      await dialog.getByText('browser-extra · Access denied', { exact: false }).waitFor()
      await dialog.getByLabel('Upstream API key').fill('wrong')
      await dialog.getByRole('button', { name: 'Test models' }).click()
      await dialog.getByText('Every model returned HTTP 401.', { exact: false }).waitFor()
      const expected = models.map(([model]) => ['/v1/chat/completions', model])
      assert.deepEqual(received, [...expected, ...expected])
      await dialog.getByLabel('Upstream API key').fill('upstream-secret')
      await endpoint.fill('https://api.example.com')
    } finally {
      await new Promise(resolve => server.close(resolve))
    }
  }
  await dialog.getByRole('button', { name: 'Create provider' }).click()
  await page.getByRole('status').filter({ hasText: 'Provider created.' }).waitFor()
  await dialog.waitFor({ state: 'hidden' })
  await page.getByRole('row').filter({ has: page.getByRole('cell', { name, exact: true }) }).waitFor()
}

function providerRow(page, name) {
  return page.getByRole('row').filter({ has: page.getByRole('cell', { name, exact: true }) })
}

/** The admission bounds the suite issues every credential with. */
const CREDENTIAL_BOUNDS = { maxConcurrent: 4, maxRate: 20, maxWebsockets: 2 }

/** Names the custom model `coding` first, then chooses its model on one provider. */
async function nameCodingModel(dialog, providerName) {
  await dialog.getByLabel('Model name').fill('coding')
  await dialog
    .getByLabel('Provider model 1 of coding')
    .selectOption({ label: `${providerName}: ${UPSTREAM_MODEL}` })
}

/** Issues a credential whose one custom model reaches one provider, returning its plaintext. */
async function issueCredential(page, providerName, keyName) {
  await page.getByRole('button', { name: 'Credentials' }).click()
  await page.getByRole('button', { name: 'Create credential' }).click()
  const dialog = page.getByRole('dialog', { name: 'Issue credential' })
  await dialog.getByPlaceholder('ci').fill(keyName)
  await nameCodingModel(dialog, providerName)
  // The provider set follows the models, so the chosen provider is now listed.
  await dialog.locator('.provider-order .binding-name').filter({ hasText: providerName }).waitFor()
  await dialog.getByLabel('Max concurrent requests').fill(String(CREDENTIAL_BOUNDS.maxConcurrent))
  await dialog.getByLabel('Max requests per second').fill(String(CREDENTIAL_BOUNDS.maxRate))
  await dialog.getByLabel('Max WebSocket connections').fill(String(CREDENTIAL_BOUNDS.maxWebsockets))
  await dialog.getByRole('button', { name: 'Submit', exact: true }).click()
  await page.locator('.credential-card code').waitFor()
  const secret = (await page.locator('.credential-card code').innerText()).trim()
  await page.getByRole('button', { name: 'I have stored it' }).click()
  return secret
}

/** Creates a regular account and returns its name with its one-time password. */
async function createAccount(page, name) {
  await page.getByRole('button', { name: 'Accounts' }).click()
  await page.getByRole('button', { name: 'New account' }).click()
  await page.getByPlaceholder('analyst').fill(name)
  await page.getByRole('button', { name: 'Create account' }).click()
  await page.getByRole('heading', { name: 'Password for the new account' }).waitFor()
  const generated = (await page.locator('.credential-card code').innerText()).trim()
  await page.getByRole('button', { name: 'I have stored it' }).click()
  return generated
}

/**
 * Edits one issued credential from the edit dialog.
 *
 * The whole point of the edit is that the credential survives it, so this walks
 * a single credential through a rename, a status change, a bound change, a
 * cleared bound, a second provider for its custom model, and a default change,
 * and checks that the list and the details show each one afterwards.
 */
async function editCredential(page, keyName, providerName, label, issuedCredential) {
  const row = (name) =>
    page.getByRole('row').filter({ has: page.getByRole('cell', { name, exact: true }) })
  const dialog = page.getByRole('dialog', { name: 'Edit credential' })

  await row(keyName).getByRole('button', { name: 'Edit', exact: true }).click()

  // The stored bounds come back as drafts, so the edit starts from what is stored.
  assert.equal(await dialog.getByLabel('Max concurrent requests').inputValue(), String(CREDENTIAL_BOUNDS.maxConcurrent))
  assert.equal(await dialog.getByLabel('Max WebSocket connections').inputValue(), String(CREDENTIAL_BOUNDS.maxWebsockets))
  assert.equal(await dialog.getByLabel('Model name').inputValue(), 'coding')

  // A bound of zero is refused in the page, so no request is sent and the
  // dialog stays open on the credential as it was.
  await dialog.getByLabel('Max concurrent requests').fill('0')
  await dialog.getByRole('button', { name: 'Save changes' }).click()
  await dialog.getByText('A bound must be at least 1.').waitFor()

  // So is a value that is not a count at all.
  await dialog.getByLabel('Max concurrent requests').fill('lots')
  await dialog.getByRole('button', { name: 'Save changes' }).click()
  await dialog.getByText('Enter a whole number').waitFor()

  // Rename the credential, disable it, retune two bounds, and clear the third.
  const editedName = `ci-edited-${label}`
  await dialog.getByLabel('Name', { exact: true }).fill(editedName)
  await dialog.getByLabel('Status').selectOption('disabled')
  await dialog.getByLabel('Max concurrent requests').fill('6')
  await dialog.getByLabel('Max requests per second').fill('9')
  await dialog.getByLabel('Max WebSocket connections').fill('')
  const expiry = new Date(Date.now() + 90 * 24 * 3600 * 1000)
  const pad = (part) => String(part).padStart(2, '0')
  const expiryDraft =
    `${expiry.getFullYear()}-${pad(expiry.getMonth() + 1)}-${pad(expiry.getDate())}` +
    `T${pad(expiry.getHours())}:${pad(expiry.getMinutes())}`
  await dialog.getByLabel('Expires').fill(expiryDraft)
  await dialog.getByRole('button', { name: 'Save changes' }).click()
  await dialog.waitFor({ state: 'hidden' })

  await row(editedName).getByRole('cell', { name: 'conc 6, rate 9' }).waitFor()
  await row(editedName).getByRole('cell', { name: 'disabled', exact: true }).waitFor()

  // A second provider joins the credential by giving its custom model a model
  // there; the provider set follows, and the new provider becomes the default.
  const orderedProvider = `browser-ordered-${label}`
  await createProvider(page, orderedProvider)
  await page.getByRole('button', { name: 'Credentials' }).click()
  await row(editedName).getByRole('button', { name: 'Edit', exact: true }).click()
  await dialog.getByRole('button', { name: 'Add a provider to coding' }).click()
  await dialog
    .getByLabel('Provider model 2 of coding')
    .selectOption({ label: `${orderedProvider}: ${UPSTREAM_MODEL}` })
  assert.deepEqual(await dialog.locator('.provider-order .binding-name').allInnerTexts(), [providerName, orderedProvider])
  await dialog.getByLabel('Default provider').selectOption({ label: orderedProvider })
  await dialog.getByRole('button', { name: 'Save changes' }).click()
  await dialog.waitFor({ state: 'hidden' })
  await row(editedName)
    .getByRole('cell', { name: new RegExp(`${providerName}.*${orderedProvider} \\(default\\)`) })
    .waitFor()
  await row(editedName)
    .getByRole('cell', { name: `coding (default) → ${providerName}: ${UPSTREAM_MODEL}, ${orderedProvider}: ${UPSTREAM_MODEL}` })
    .waitFor()

  // Cancelling an edit discards the drafts and leaves the credential as stored.
  await row(editedName).getByRole('button', { name: 'Edit', exact: true }).click()
  await dialog.getByLabel('Name', { exact: true }).fill('discarded-name')
  await dialog.getByRole('button', { name: 'Cancel' }).click()
  await dialog.waitFor({ state: 'hidden' })
  await row(editedName).waitFor()
  assert.equal(await page.getByText('discarded-name').count(), 0)

  // The details show what is stored, and lead to the same edit.
  await row(editedName).getByRole('button', { name: 'Details' }).click()
  const details = page.getByRole('dialog', { name: `Credential ${editedName}` })
  await details.getByRole('cell', { name: 'coding (default)' }).waitFor()
  await details.getByText(expiry.getFullYear().toString(), { exact: false }).first().waitFor()
  await details.getByRole('button', { name: 'Edit' }).click()
  await details.waitFor({ state: 'hidden' })
  await dialog.getByRole('button', { name: 'Cancel' }).click()
  await dialog.waitFor({ state: 'hidden' })

  // The page offers no way to see or replace an issued plaintext: the credential
  // is edited in place, and the only one-time secret remains the rotation one.
  const issuedKeyId = issuedCredential.split('.', 1)[0]
  await row(editedName).getByRole('cell', { name: issuedKeyId, exact: true }).waitFor()
  assert.equal(await row(editedName).locator('input').count(), 0)
  return editedName
}

async function runSuite(browser, origin, label) {
  const context = await browser.newContext()
  const page = await context.newPage()
  const checkCache = attachAdminCacheGuard(page)
  try {
    await page.goto(origin, { waitUntil: 'networkidle' })
    await page.getByRole('heading', { name: 'Sign in' }).waitFor()
    await page.getByRole('button', { name: '中文', exact: true }).click()
    await page.getByRole('heading', { name: '登录' }).waitFor()
    await page.reload({ waitUntil: 'networkidle' })
    await page.getByRole('heading', { name: '登录' }).waitFor()
    await page.getByRole('button', { name: 'EN', exact: true }).click()
    await page.getByRole('heading', { name: 'Sign in' }).waitFor()
    if (label === 'hosted') {
      const document = await page.evaluate(async () => {
        const response = await fetch('/', { credentials: 'same-origin' })
        return {
          type: response.headers.get('content-type'),
          cache: response.headers.get('cache-control'),
        }
      })
      assert.match(document.type ?? '', /text\/html/)
      assert.equal(document.cache, 'no-store')
    }

    const unauthenticated = await page.evaluate(async () => {
      const response = await fetch('/admin/api/accounts', { credentials: 'same-origin' })
      return { status: response.status, cache: response.headers.get('cache-control') }
    })
    assert.equal(unauthenticated.status, 401)
    assert.equal(unauthenticated.cache, 'no-store')

    // A wrong password and a wrong account name fail identically, so neither
    // reveals whether the named account exists.
    await page.getByLabel('Account').fill(accountName)
    await page.getByLabel('Password').fill('not-the-password')
    await page.getByRole('button', { name: 'Sign in' }).click()
    await page.getByRole('alert').filter({ hasText: 'Invalid credentials' }).waitFor()

    await page.getByLabel('Account').fill(accountName)
    await page.getByLabel('Password').fill(password)
    await page.getByRole('button', { name: 'Sign in' }).click()
    await page.getByRole('heading', { name: 'Credentials' }).waitFor()

    await page.reload({ waitUntil: 'networkidle' })
    await page.getByRole('heading', { name: 'Credentials' }).waitFor()

    const csrf = await page.evaluate(async () => {
      const response = await fetch('/admin/api/accounts', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ name: 'csrf-rejected', role: 'user', status: 'enabled' }),
      })
      return { status: response.status, cache: response.headers.get('cache-control') }
    })
    assert.equal(csrf.status, 403)
    assert.equal(csrf.cache, 'no-store')

    // A provider issues no credential of its own, so nothing is shown when one
    // is created. Its dialog takes several allowed models at once.
    const providerName = `browser-${label}`
    await page.getByRole('button', { name: 'Providers' }).click()
    await page.getByRole('button', { name: 'New provider' }).click()
    const providerDialog = page.getByRole('dialog', { name: 'Add provider' })
    await providerDialog.getByPlaceholder('primary-openai').waitFor()
    await providerDialog.getByRole('button', { name: 'Cancel' }).click()
    await providerDialog.waitFor({ state: 'hidden' })
    await createProvider(page, providerName, [
      [UPSTREAM_MODEL, '2.5'],
      ['browser-extra', '5'],
    ])
    assert.equal(await page.locator('.credential-card').count(), 0)
    await providerRow(page, providerName).getByRole('cell', { name: `${UPSTREAM_MODEL}, browser-extra` }).waitFor()

    // The details list every allowed model with its ratio and lead to the edit,
    // which withdraws a model when its row is removed and the dialog saved.
    await providerRow(page, providerName).getByRole('button', { name: 'Details' }).click()
    const providerDetails = page.getByRole('dialog', { name: `Provider ${providerName}` })
    await providerDetails.getByRole('cell', { name: 'browser-extra' }).waitFor()
    await providerDetails.getByRole('cell', { name: '5', exact: true }).waitFor()
    await providerDetails.getByRole('button', { name: 'Edit' }).click()
    const providerEdit = page.getByRole('dialog', { name: 'Edit provider' })
    assert.equal(await providerEdit.getByLabel('Upstream model 2').inputValue(), 'browser-extra')
    assert.equal(await providerEdit.getByLabel('Upstream API key').inputValue(), '')
    await providerEdit.getByRole('button', { name: 'Remove model 2' }).click()
    await providerEdit.getByRole('button', { name: 'Save changes' }).click()
    await page.getByRole('status').filter({ hasText: 'Provider updated.' }).waitFor()
    await providerEdit.waitFor({ state: 'hidden' })
    await providerRow(page, providerName).getByRole('cell', { name: UPSTREAM_MODEL, exact: true }).waitFor()

    // A malformed ratio is refused before anything is written.
    await providerRow(page, providerName).getByRole('button', { name: 'Edit', exact: true }).click()
    await providerEdit.getByLabel('Cost ratio 1').fill('0')
    await providerEdit.getByRole('button', { name: 'Save changes' }).click()
    await providerEdit.getByText('A cost ratio is a positive number').waitFor()
    await providerEdit.getByRole('button', { name: 'Cancel' }).click()
    await providerEdit.waitFor({ state: 'hidden' })

    // The baseline is chosen in settings; every ratio is then measured against it.
    await page.getByRole('button', { name: 'Settings' }).click()
    await page.getByLabel('Baseline model').selectOption({ label: `${UPSTREAM_MODEL} · 2.5` })
    await page.getByRole('button', { name: 'Set baseline' }).click()
    await page.getByRole('status').filter({ hasText: 'Baseline changed.' }).waitFor()
    await page.getByLabel('Baseline model').locator('option:checked', { hasText: `${UPSTREAM_MODEL} · 1` }).waitFor({ state: 'attached' })

    const keyName = `ci-${label}`
    const createdCredential = await issueCredential(page, providerName, keyName)
    assert.match(createdCredential, /^.+\..+$/)
    await page
      .getByRole('row')
      .filter({ has: page.getByRole('cell', { name: keyName, exact: true }) })
      .getByRole('cell', { name: `coding (default) → ${providerName}: ${UPSTREAM_MODEL}` })
      .waitFor()
    assert.deepEqual(await storedCredentialTraces(page, createdCredential), {
      local: false,
      session: false,
    })

    // A bound the operator set is shown on the row, so the page never hides the
    // limit that is shaping the credential's own traffic.
    const boundSummary = `conc ${CREDENTIAL_BOUNDS.maxConcurrent}, rate ${CREDENTIAL_BOUNDS.maxRate}, WS ${CREDENTIAL_BOUNDS.maxWebsockets}`
    await page
      .getByRole('row')
      .filter({ has: page.getByRole('cell', { name: keyName, exact: true }) })
      .getByRole('cell', { name: boundSummary })
      .waitFor()

    // A bound of zero would forbid all traffic rather than bound it, so the page
    // refuses it and issues nothing instead of sending a form the server rejects.
    await page.getByRole('button', { name: 'Credentials' }).click()
    await page.getByRole('button', { name: 'Create credential' }).click()
    const rejectedDialog = page.getByRole('dialog', { name: 'Issue credential' })
    await rejectedDialog.getByPlaceholder('ci').fill(`${keyName}-rejected`)
    await rejectedDialog.getByRole('button', { name: 'Submit', exact: true }).click()
    assert.equal(await rejectedDialog.locator('input:invalid').count(), 1)
    assert.equal(await rejectedDialog.locator('select:invalid').count(), 1)
    await nameCodingModel(rejectedDialog, providerName)
    await rejectedDialog.getByLabel('Max concurrent requests').fill('0')
    await rejectedDialog.getByRole('button', { name: 'Submit', exact: true }).click()
    await rejectedDialog.getByText('A bound must be at least 1.').waitFor()
    assert.equal(await page.getByRole('row').filter({ hasText: `${keyName}-rejected` }).count(), 0)

    await page.reload({ waitUntil: 'networkidle' })
    await page.getByRole('heading', { name: 'Credentials' }).waitFor()
    assert.equal(await page.locator('.credential-card').count(), 0)
    assert.equal(await page.getByText(createdCredential).count(), 0)

    const editedKeyName = await editCredential(
      page,
      keyName,
      providerName,
      label,
      createdCredential,
    )

    const rotateButton = page
      .getByRole('row')
      .filter({ has: page.getByRole('cell', { name: editedKeyName, exact: true }) })
      .getByRole('button', { name: 'Rotate credential' })
    const confirmation = page.getByRole('dialog', { name: 'Rotate credential', exact: true })
    let rotations = 0
    page.on('request', request => {
      if (request.method() === 'POST' && request.url().endsWith(':rotate')) rotations++
    })
    await rotateButton.click()
    await confirmation.getByText(`Rotate the credential for ${editedKeyName}? The old credential stops working immediately.`,
      { exact: true }).waitFor()
    await confirmation.getByRole('button', { name: 'Cancel' }).click()
    await confirmation.waitFor({ state: 'hidden' })
    await rotateButton.click()
    await page.keyboard.press('Escape')
    await confirmation.waitFor({ state: 'hidden' })
    assert.equal(rotations, 0)
    await rotateButton.click()
    await confirmation.getByRole('button', { name: 'Confirm rotation' }).click()
    const rotationResult = page.getByRole('dialog', { name: `New credential for ${editedKeyName}` })
    await rotationResult.waitFor()
    assert.equal(rotations, 1)
    const rotatedCredential = (await rotationResult.locator('code').innerText()).trim()
    assert.notEqual(rotatedCredential, createdCredential)
    assert.deepEqual(await storedCredentialTraces(page, rotatedCredential), {
      local: false,
      session: false,
    })
    await page.getByRole('button', { name: 'I have stored it' }).click()

    await rotationResult.waitFor({ state: 'detached' })
    assert.equal(await page.getByText(rotatedCredential, { exact: true }).count(), 0)

    // A regular user manages only its own credentials, so it never sees the
    // administrator-only views.
    const userName = `analyst-${label}`
    const userPassword = await createAccount(page, userName)
    await signOut(page)
    await page.getByLabel('Account').fill(userName)
    await page.getByLabel('Password').fill(userPassword)
    await page.getByRole('button', { name: 'Sign in' }).click()
    await page.getByRole('heading', { name: 'Credentials' }).waitFor()
    assert.equal(await page.getByRole('button', { name: 'Accounts' }).count(), 0)
    assert.equal(await page.getByRole('button', { name: 'Settings' }).count(), 0)
    const userScope = await page.evaluate(async () => {
      const response = await fetch('/admin/api/accounts', { credentials: 'same-origin' })
      return response.status
    })
    assert.equal(userScope, 403)
    assert.equal(
      await page.getByRole('cell', { name: keyName, exact: true }).count(),
      0,
      'a regular user must not see another account\'s credentials',
    )

    // The Docs view is static reference, so the role gate does not hide it from
    // a regular user: a credential holder needs the addresses most.
    const docsButton = page.getByRole('button', { name: 'Docs' })
    await docsButton.click()
    await page.getByRole('heading', { name: 'Docs' }).waitFor()
    assert.equal(await docsButton.getAttribute('aria-current'), 'page')
    const docsRoutes = page.locator('table').first().locator('tbody tr')
    assert.equal(await docsRoutes.count(), 4)
    await page.getByRole('cell', { name: '/v1/messages' }).waitFor()
    await page.getByText('x-api-key', { exact: true }).first().waitFor()
    // Every example carries the placeholders, never a credential from this run.
    assert.equal(await page.getByText(createdCredential).count(), 0)
    assert.equal(await page.locator('pre').count(), 3)
    // Leaving the view must not leave its state behind.
    await page.getByRole('button', { name: 'Credentials' }).click()
    await page.getByRole('heading', { name: 'Credentials' }).waitFor()
    assert.equal(await docsButton.getAttribute('aria-current'), null)
    assert.equal(await page.locator('pre').count(), 0)

    await signOut(page)
    await page.getByLabel('Account').fill(accountName)
    await page.getByLabel('Password').fill(password)
    await page.getByRole('button', { name: 'Sign in' }).click()
    await page.getByRole('heading', { name: 'Credentials' }).waitFor()

    const logQueries = []
    const onLogRequest = (request) => {
      const url = new URL(request.url())
      if (url.pathname === '/admin/api/request-logs') logQueries.push(url.searchParams)
    }
    page.on('request', onLogRequest)
    await page.getByRole('button', { name: 'Request logs' }).click()
    await page.getByRole('button', { name: 'Apply filters' }).waitFor()
    await page.locator('label').filter({ hasText: 'Transport' }).locator('select').selectOption('http')
    await page.getByRole('status').filter({ hasText: 'Filters are edited but not applied' }).waitFor()
    await page.getByRole('button', { name: 'Apply filters' }).click()
    await waitFor(() => logQueries.some((query) => query.get('transport_type') === 'http'), 'applied log filter was not sent')
    const applied = logQueries.filter((query) => query.get('transport_type') === 'http')
    assert.equal(applied.at(-1).has('after_id'), false)
    await waitFor(
      () => page.getByRole('button', { name: 'Apply filters' }).isEnabled(),
      'applying filters left the page busy',
    )
    await page.locator('label').filter({ hasText: 'Transport' }).locator('select').selectOption('websocket')
    await page.getByRole('status').filter({ hasText: 'Filters are edited but not applied' }).waitFor()
    const beforeDraft = logQueries.length
    await delay(200)
    assert.equal(logQueries.length, beforeDraft, 'editing filters must not page with a draft cursor')
    await page.getByRole('button', { name: 'Apply filters' }).click()
    await waitFor(
      () => logQueries.some((query) => query.get('transport_type') === 'websocket' && !query.has('after_id')),
      'changing filters must restart without the previous cursor',
    )
    page.off('request', onLogRequest)

    const signOutButton = page.getByRole('button', { name: 'Sign out' })
    await waitFor(() => signOutButton.isEnabled(), 'the page stayed busy after applying filters')
    await signOutButton.click()
    await page.getByRole('heading', { name: 'Sign in' }).waitFor()
    await page.reload({ waitUntil: 'networkidle' })
    await page.getByRole('heading', { name: 'Sign in' }).waitFor()
    checkCache()
  } finally {
    await context.close()
  }
}

async function signOut(page) {
  const button = page.getByRole('button', { name: 'Sign out' })
  await waitFor(() => button.isEnabled(), 'the page stayed busy')
  await button.click()
  await page.getByRole('heading', { name: 'Sign in' }).waitFor()
}

async function runExpiry(browser, origin) {
  const context = await browser.newContext()
  const page = await context.newPage()
  try {
    await signIn(page, origin)
    await delay(expirySessionTtlMs + 1_200)
    await page.reload({ waitUntil: 'networkidle' })
    await page.getByRole('heading', { name: 'Sign in' }).waitFor()
  } finally {
    await context.close()
  }
}

const directory = mkdtempSync(join(tmpdir(), 'tokenstream-admin-browser-'))
let main
let mainVite
let expiry
let expiryVite
let browser
try {
  main = await startGateway({
    name: 'admin-browser-main',
    directory,
    sessionTtlMs: mainSessionTtlMs,
  })
  mainVite = await startVite(main.adminPort)
  expiry = await startGateway({
    name: 'admin-browser-expiry',
    directory,
    sessionTtlMs: expirySessionTtlMs,
  })
  expiryVite = await startVite(expiry.adminPort)
  browser = await chromium.launch({ headless: true })
  await runSuite(browser, `http://127.0.0.1:${main.adminPort}`, 'hosted')
  console.log('passed control-plane hosted administration page')
  await runSuite(browser, `http://127.0.0.1:${mainVite.port}`, 'proxied')
  console.log('passed development-server proxied administration page')
  await runExpiry(browser, `http://127.0.0.1:${expiry.adminPort}`)
  console.log('passed hosted session expiry')
  await runExpiry(browser, `http://127.0.0.1:${expiryVite.port}`)
  console.log('passed proxied session expiry')
} finally {
  if (browser) await browser.close()
  await stop(mainVite?.child)
  await stop(expiryVite?.child)
  await stop(main?.processHandle)
  await stop(expiry?.processHandle)
}
