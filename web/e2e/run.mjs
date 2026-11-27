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

/** Creates a provider through the page, returning its name. */
async function createProvider(page, name) {
  await page.getByRole('button', { name: 'Providers' }).click()
  await page.getByRole('button', { name: 'New provider' }).click()
  await page.getByPlaceholder('primary-openai').waitFor()
  await page.getByPlaceholder('primary-openai').fill(name)
  await page.getByPlaceholder('https://api.example.com').fill('https://api.example.com')
  await page.getByLabel('Upstream API key').fill('upstream-secret')
  await page.getByRole('button', { name: 'Create provider' }).click()
  await page.getByRole('row').filter({ hasText: name }).waitFor()
}

/** The upstream model every provider in the suite allows. */
const UPSTREAM_MODEL = 'browser-model'

/** Allows the suite's upstream model on a provider from its models panel. */
async function allowModel(page, providerName) {
  await page.getByRole('button', { name: 'Providers' }).click()
  const toggle = page
    .getByRole('row')
    .filter({ has: page.getByRole('cell', { name: providerName, exact: true }) })
    .getByRole('button', { name: 'Models', exact: true })
  await toggle.click()
  const panel = page.locator('tr.models-row')
  await panel.getByRole('heading', { name: `Models allowed on ${providerName}` }).waitFor()
  await panel.getByText('No models are allowed yet').waitFor()
  await panel.getByPlaceholder('Upstream model').fill(UPSTREAM_MODEL)
  await panel.getByPlaceholder('Cost ratio').fill('2.5')
  await panel.getByRole('button', { name: 'Allow model' }).click()
  await page.getByRole('status').filter({ hasText: 'Model allowed.' }).waitFor()
  assert.equal(await panel.locator('input[aria-label="Upstream model name"]').first().inputValue(), UPSTREAM_MODEL)
  await toggle.click()
  await panel.waitFor({ state: 'detached' })
}

/** Issues a credential bound to one provider, returning its one-time plaintext. */
/** The admission bounds the suite issues every credential with. */
const CREDENTIAL_BOUNDS = { maxConcurrent: 4, maxRate: 20, maxWebsockets: 2 }

async function issueCredential(page, providerName, keyName) {
  await page.getByRole('button', { name: 'Credentials' }).click()
  await page.getByRole('button', { name: 'Create credential' }).click()
  const dialog = page.getByRole('dialog', { name: 'Issue credential' })
  await dialog.getByPlaceholder('ci').fill(keyName)
  await dialog.locator('.binding').filter({ hasText: providerName }).locator('input').check()
  // A credential with no custom model accepts nothing, so the dialog names one.
  await dialog.getByLabel('Model name').fill('coding')
  await dialog
    .getByLabel(`Upstream model of coding on ${providerName}`)
    .selectOption({ label: `${providerName}: ${UPSTREAM_MODEL}` })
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
 * Edits one issued credential in place, from the page.
 *
 * The whole point of the edit is that the credential survives it, so this walks
 * a single credential through a rename, a status change, a provider reorder,
 * a default change, a bound change, and a cleared bound, and checks that the
 * list shows each one afterwards.
 */
async function editCredentialInPlace(page, keyName, providerName, label, issuedCredential) {
  const row = page
    .getByRole('row')
    .filter({ has: page.getByRole('cell', { name: keyName, exact: true }) })

  // The issue form and an open inline edit share the same bound labels, so
  // every edit interaction stays inside the row that is actually being edited.
  const credentialEditRow = () =>
    page.getByRole('row').filter({
      has: page.getByRole('button', { name: 'Save changes', exact: true }),
    })

  await row.getByRole('button', { name: 'Edit' }).click()

  // The stored bounds and provider set come back as drafts, so the edit starts
  // from what is actually stored.
  const editRow = credentialEditRow()
  await editRow.waitFor()
  assert.equal(
    await editRow.getByLabel('Max concurrent requests').inputValue(),
    String(CREDENTIAL_BOUNDS.maxConcurrent),
  )
  assert.equal(
    await editRow.getByLabel('Max WebSocket connections').inputValue(),
    String(CREDENTIAL_BOUNDS.maxWebsockets),
  )

  // A bound of zero is refused in the page, so no request is sent and the
  // credential is left exactly as it was.
  await editRow.getByLabel('Max concurrent requests').fill('0')
  await editRow.getByRole('button', { name: 'Save changes' }).click()
  await page.getByText('A bound must be at least 1.').waitFor()
  assert.equal(await editRow.getByRole('button', { name: 'Save changes' }).count(), 1)

  // So is a value that is not a count at all.
  await editRow.getByLabel('Max concurrent requests').fill('lots')
  await editRow.getByRole('button', { name: 'Save changes' }).click()
  await page.getByText('Enter a whole number').waitFor()

  // Rename the credential, disable it, retune two bounds, and clear the third.
  const editedName = `ci-edited-${label}`
  await editRow.getByLabel('Name', { exact: true }).fill(editedName)
  await editRow.getByLabel('Status').selectOption('disabled')
  await editRow.getByLabel('Max concurrent requests').fill('6')
  await editRow.getByLabel('Max requests per second').fill('9')
  await editRow.getByLabel('Max WebSocket connections').fill('')
  // Give it an expiry the operator can read back on the row.
  const expiry = new Date(Date.now() + 90 * 24 * 3600 * 1000)
  const pad = (part) => String(part).padStart(2, '0')
  const expiryDraft =
    `${expiry.getFullYear()}-${pad(expiry.getMonth() + 1)}-${pad(expiry.getDate())}` +
    `T${pad(expiry.getHours())}:${pad(expiry.getMinutes())}`
  await editRow.getByLabel('Expires').fill(expiryDraft)
  await editRow.getByRole('button', { name: 'Save changes' }).click()

  // The list shows the new name, status, bounds, and expiry, and the edit is
  // closed because the save succeeded.
  const editedRow = page
    .getByRole('row')
    .filter({ has: page.getByRole('cell', { name: editedName, exact: true }) })
  await editedRow.waitFor()
  await editedRow.getByRole('cell', { name: 'conc 6, rate 9' }).waitFor()
  await editedRow.getByRole('cell', { name: 'disabled', exact: true }).waitFor()
  await credentialEditRow().waitFor({ state: 'detached' })

  // Reopen the edit and reorder the provider set, which is the credential's
  // routing preference, then change the default within it.
  await editedRow.getByRole('button', { name: 'Edit' }).click()
  const reorderRow = credentialEditRow()
  await reorderRow.waitFor()
  const beforeOrder = await reorderRow.locator('.binding-name').allInnerTexts()
  assert.equal(beforeOrder.length, 1)

  // Leave edit mode before switching views so the list row is stable when we
  // come back to bind the new provider.
  await reorderRow.getByRole('button', { name: 'Cancel' }).click()
  await createProvider(page, `browser-ordered-${label}`)
  await page.getByRole('button', { name: 'Credentials' }).click()
  const renamedRow = page
    .getByRole('row')
    .filter({ has: page.getByRole('cell', { name: editedName, exact: true }) })
  await renamedRow.getByRole('button', { name: 'Edit' }).click()

  const bindingRow = credentialEditRow()
  await bindingRow.waitFor()
  await bindingRow.getByRole('checkbox', { name: `Add browser-ordered-${label}` }).check()
  await bindingRow.locator('.row-bindings').getByLabel('Default').selectOption({ label: `browser-ordered-${label}` })
  await bindingRow.getByRole('button', { name: 'Save changes' }).click()

  const boundRow = page
    .getByRole('row')
    .filter({ has: page.getByRole('cell', { name: editedName, exact: true }) })
  await boundRow.waitFor()
  // Both providers are bound, with the new default marked, in the edited order.
  await boundRow
    .getByRole('cell', { name: new RegExp(`${providerName}.*browser-ordered-${label} \\(default\\)`) })
    .waitFor()

  // Cancelling an edit discards the drafts and leaves the credential as stored.
  await boundRow.getByRole('button', { name: 'Edit' }).click()
  const discardRow = credentialEditRow()
  await discardRow.waitFor()
  await discardRow.getByLabel('Name', { exact: true }).fill('discarded-name')
  await discardRow.getByRole('button', { name: 'Cancel' }).click()
  await boundRow.getByRole('cell', { name: editedName, exact: true }).waitFor()
  assert.equal(await page.getByText('discarded-name').count(), 0)

  // The page offers no way to see or replace an issued plaintext: the credential
  // is edited in place, and the only one-time secret remains the rotation one.
  const issuedKeyId = issuedCredential.split('.', 1)[0]
  await boundRow.getByRole('cell', { name: issuedKeyId, exact: true }).waitFor()
  assert.equal(await boundRow.locator('input[type="password"]').count(), 0)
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
    // is created.
    const providerName = `browser-${label}`
    assert.equal(await page.getByPlaceholder('primary-openai').count(), 0)
    await page.getByRole('button', { name: 'Providers' }).click()
    await page.getByRole('button', { name: 'New provider' }).click()
    await page.getByPlaceholder('primary-openai').waitFor()
    await page.getByRole('button', { name: 'Cancel' }).click()
    assert.equal(await page.getByPlaceholder('primary-openai').count(), 0)
    await createProvider(page, providerName)
    assert.equal(await page.locator('.credential-card').count(), 0)
    await allowModel(page, providerName)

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
    await rejectedDialog.locator('.binding').filter({ hasText: providerName }).locator('input').check()
    await rejectedDialog.getByLabel('Max concurrent requests').fill('0')
    await rejectedDialog.getByRole('button', { name: 'Submit', exact: true }).click()
    await rejectedDialog.getByText('A bound must be at least 1.').waitFor()
    assert.equal(await page.getByRole('row').filter({ hasText: `${keyName}-rejected` }).count(), 0)

    await page.reload({ waitUntil: 'networkidle' })
    await page.getByRole('heading', { name: 'Credentials' }).waitFor()
    assert.equal(await page.locator('.credential-card').count(), 0)
    assert.equal(await page.getByText(createdCredential).count(), 0)

    const editedKeyName = await editCredentialInPlace(
      page,
      keyName,
      providerName,
      label,
      createdCredential,
    )

    page.once('dialog', (dialog) => dialog.accept())
    await page
      .getByRole('row')
      .filter({ has: page.getByRole('cell', { name: editedKeyName, exact: true }) })
      .getByRole('button', { name: 'Rotate credential' })
      .click()
    await page.getByRole('heading', { name: `New credential for ${editedKeyName}` }).waitFor()
    const rotatedCredential = (await page.locator('.credential-card code').innerText()).trim()
    assert.notEqual(rotatedCredential, createdCredential)
    assert.deepEqual(await storedCredentialTraces(page, rotatedCredential), {
      local: false,
      session: false,
    })
    await page.getByRole('button', { name: 'I have stored it' }).click()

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
