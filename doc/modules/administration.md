# Administration

## Purpose

Serve the control plane: account sessions with a role gate, account, credential, provider, and request-log APIs, and the administration page compiled into the process.

## Design

The page and the API share one origin ([ADR 0009](../adr/0009-same-origin-administration.md), [ADR 0002](../adr/0002-dual-planes-in-one-process.md)). The control-plane listener serves the compiled entry document and its own assets from the process. There is no second origin and no cross-site cookie exception.

The control plane authenticates accounts, not a process-wide passphrase ([ADR 0012](../adr/0012-account-sessions-and-two-roles.md)). Sign-in takes a name and a password, verifies the stored hash, and establishes a short-lived HTTP-only same-site session, also marked secure on a secure origin. State-changing endpoints require CSRF protection. Every administration API path stays behind the session. The page itself is served before a session exists, because it must load in order to offer sign-in.

The **bootstrap administrator** is the account that exists before any other, created from the configured administrator credentials when the store holds no account. It owns the credentials that predate accounts, and it can be neither disabled nor demoted, so a deployment always retains a way back into its own accounts.

**Authorization is decided once per request**, from the session's account and role, before the route handler runs. A regular user reaches only its own credentials, including their custom models, and request logs, and may read provider allowlists and the cost baseline to choose targets. Accounts, provider writes, allowed-model and baseline writes, and process settings are administrator surfaces, as is the operational exposition, and a regular user receives `403` on them rather than a `404` that would hide the resource's existence. A provider's health state and its maintenance control are part of the provider surface ([ADR 0018](../adr/0018-probe-derived-provider-isolation.md)): maintenance is a statement about which upstreams this gateway trusts, and a regular account has no standing to make one. A regular user naming another account on a write receives `403`; naming a non-existent account receives `404`.

The page renders only the surfaces the signed-in role may reach, so a regular user never sees a control it cannot use. Hiding is presentation, not enforcement: the API decides, and the page follows.

Process settings are listed and updated through the administration API and shown as a table on the page ([ADR 0011](../adr/0011-defaulted-local-settings.md)). Secret settings are write-only. Password and master-key changes apply immediately; listen addresses and other bind-time settings persist and apply on the next start.

JSON responses, including errors and empty success bodies, forbid shared caching so session material and one-time credentials cannot linger in intermediaries or the browser cache. A successful page build is not a release substitute for real browser sign-in, restoration, credential handling, expiry, and sign-out.

Lists use increasing-ID cursors ([ADR 0010](../adr/0010-dual-storage-and-cursor-lists.md)). The page keeps two filter states: conditions being edited, and the conditions that produced the rows on screen. Advancing always uses the applied conditions with the cursor those conditions produced.

The page presents five views: credentials, providers, accounts, request logs, and settings. A sixth view, docs, presents the data-plane integration reference and is described under [The docs view](#the-docs-view).

From a credential row, the operator can open a debug dialog, mark a temporary condition on each bound provider, and send messages. A message goes to the provider the credential's routing selects and names the upstream model of the credential's default custom model there. The dialog shows three kinds of message together: the operator's text, the model's text when a provider returned some, and a debug note for the route or the failure. Changing a condition changes the next message and leaves earlier messages as they were. The dialog does not write provider health. It contacts an upstream only for one admitted completion, and it does not reveal a credential secret.

Public paths and bodies are in the [architecture document](../architecture.md). Provider, allowed-model, and baseline writes follow the [providers design](./providers.md), and custom models are part of credential writes in the [credentials design](./credentials.md). The page's visual language is specified under [Page presentation](#page-presentation); new operator surfaces follow that language rather than inventing a second look.

## Core flows

```mermaid
sequenceDiagram
    participant B as Browser
    participant C as ControlPlane
    participant G as Role gate
    participant P as Providers
    participant K as Credentials
    participant Logs as RequestLogs

    B->>C: GET page
    C-->>B: Entry document, no session required
    B->>C: POST session with name and password
    alt Unknown account, invalid password, or hashing exhausted
        C-->>B: Authentication failure
    else Valid
        C-->>B: Session cookie, account name, and role
        B->>C: Any administration request
        C->>G: Resolve account and role
        alt Role does not reach the surface
            G-->>B: 403
        else Allowed
            G-->>C: Continue
            B->>C: Create or rotate a credential
            C->>K: CSRF-checked write, owner-checked
            K-->>C: Redacted credential, plaintext once
            C-->>B: no-store JSON
            opt Regular user names another account
                C-->>B: 403
            end
            B->>C: Edit an issued credential
            C->>K: CSRF-checked write, owner-checked
            K-->>C: Redacted credential, never a plaintext
            C-->>B: no-store JSON
            opt Edit names an invalid configuration
                C-->>B: 400, nothing written
            end
            opt Administrator edits a provider, its allowed models, or the baseline
                C->>P: CSRF-checked write
                P-->>C: Redacted provider, allowed models, or baseline
                C-->>B: no-store JSON
            end
            B->>C: Read or change process settings
            C-->>B: Redacted settings table, no-store JSON
            B->>C: Query logs with applied filters and cursor
            C->>Logs: id greater than after_id, same filters
            Logs-->>C: items and next_after_id
            C-->>B: no-store JSON
            opt Operator edits filters without applying
                Note over B: Displayed rows and cursor stay on the applied set
            end
            opt Operator applies or clears filters
                B->>C: Restart list from the beginning
            end
        end
    end
```

A plaintext development origin drops only the secure cookie attribute. HTTP-only and same-site restrictions remain. That mode may also allow non-HTTPS provider endpoints.

## Invariants

- The page never receives upstream secrets, gateway secrets after initial creation, password hashes, encryption material, or master-key plaintext.
- A half-edited filter form never combines one condition set with another set's cursor.
- Provider deletion that is blocked by log, binding, or cost-baseline association returns `409` with `provider_in_use` and directs the administrator to disable.
- Allowing more than the maximum of 200 models on one provider returns `409` with `provider_model_limit`.
- Authorization is decided from the session before dispatch. A handler never decides whether the caller may reach it.
- Only an administrator reads a provider's health state, edits its probe configuration, or enters and leaves maintenance.
- A regular user reads and writes only its own credentials and their custom models, and sees only its own request logs.
- The operational exposition is an administrator surface. It is served only to an authenticated administrator, is not cacheable, and is served at no data-plane path.
- Disabling an account stops its new data-plane traffic immediately; already admitted streams keep running.
- A credential's plaintext is returned exactly once, at creation and at rotation, to whichever account owns it.
- An issued credential is edited from its edit dialog through the same owner-checked path as its creation, and an edit neither returns a plaintext nor changes the key identifier or the secret.
- A credential debug check does not persist its conditions and does not reveal a credential secret. It contacts an upstream only for one admitted completion to the selected provider.
- Control-plane hashing and database work use the reserved control-plane budgets so a burst of sign-ins or rotations cannot consume data-plane verification capacity ([ADR 0006](../adr/0006-fail-closed-resource-bounds.md)).
- Hashed page assets may cache long-lived. The entry document does not, so a replaced binary is picked up on the next navigation.
- The docs view is static and role-independent. It reaches no administration endpoint, and the examples it shows never carry a real credential.

## Failures and bounds

- Missing or expired sessions fail authentication. Invalid CSRF protection fails the state-changing request.
- An internal failure answers a generic error to the caller and reports the cause on the process standard error stream. Query strings, credential values, and payload text stay out of that report.
- General request rate limiting is out of scope. Connection cap, body timeout, hashing budget, and database deadlines are process bounds, not an application limiter.
- Credential binding sets and account lists are bounded, so a write that names an oversized set is rejected before persistence.
- The active session count is bounded, so a sign-in burst fails with a capacity error rather than growing the map.
- Browser acceptance of reachability, sign-in, restoration, credential handling, expiry, and sign-out is a release check, both against the control-plane hosted page and against the development-server proxy.

## The docs view

The docs view is the integration entry point for whoever holds an issued credential. Without it, the addresses, protocol pairings, and credential-header rules exist only in the developer-facing material, so reaching a working client depends on asking a person.

The view is static copy. It reads nothing and sends nothing: it adds no administration endpoint, performs no lookup, and issues no request against the data plane. Signing in is the only precondition, and the view is not a role-gated surface — a regular user reaches it exactly as an administrator does, because the reader it serves is the credential holder.

Its content is fixed by the architecture document rather than chosen by the page. The base address is this instance's data-plane listen address, written as a placeholder that the reader replaces. The endpoint table repeats the public route allowlist row for row, giving each route its protocol, method, path, credential header, and transport. Each HTTP route carries one runnable example built from placeholders alone, so no example can require or reveal a real credential, and the WebSocket route is described by its upgrade rather than by an example a shell could not run. Troubleshooting names only the failures a client meets first: a rejected credential, a protocol presented against the wrong path, and an unavailable provider, which is refused rather than rerouted.

Because the copy is written twice, the page's rows are pinned by a test that fails when the allowlist grows and the view does not follow. That test is the guard; the duplicate prose is accepted drift.

This view is presentation only. It does not change the data-plane public contract or the allowlist, adds no per-provider or generated content, and offers no way to enter a credential, run a request, or reach an SDK example.

## Page presentation

The administration page is an operator console: compact, quiet, and denser than a marketing site. It configures providers, inspects transport metadata, and edits process settings. Decorative gradients, drop shadows, display headings, and a second navigation row under the title are out of language.

Name each role once and reuse those names. A new surface does not introduce a second palette, type scale, or spacing grid.

### Layout

- Sticky top chrome on a hairline, about 44px tall. Identity on the left, primary views next to it, the language control and session action on the right. The language control is present before sign-in.
- Below 780px, identity, the language control, and the session action stay on the first row; the views wrap onto the second.
- Signed-in content fills the viewport width, with a modest side inset and no maximum. The page has a 1024px minimum width so tables stay one row; a narrower viewport scrolls horizontally.
- Each view has a small page title and one muted sentence. The title names the view; it is not a hero.
- A scan of many rows uses a table that stretches with the page. Filters sit in one compact toolbar row with the table they control. An account create form and a newly issued credential use a card. Before rotation, a page dialog names the credential and warns that the old secret will stop working immediately. Cancel or Escape dismisses it. Only explicit confirmation starts rotation. After rotation, a modal presents the new credential once, with copy and dismissal actions. Closing it clears the plaintext. Providers and credentials are created, read, and edited in dialogs: paper, a hairline, and no shadow.
- Each provider is one table row and shows its name, protocol, status, health, endpoint, allowed models (one per line), and bounds. Each credential is one table row and shows its name, status, ordered providers with the default marked, its custom model names with the default marked, its bounds, and its key identifier.
- A row's Details opens a read-only dialog with every stored, non-secret field, including a provider's allowed models with their cost ratios or a credential's custom models with their targets, and leads to Edit.
- A create dialog stays closed until the operator opens it with New provider or Create credential. An edit dialog opens from a row's Edit or from Details. Both present every editable field and start from what is stored. Cancel, Escape, or a successful save closes the dialog and discards the draft; a failed check stays in the dialog with its draft intact.
- The provider dialog requires one to 200 allowed models, each an upstream name and a cost ratio. The protocol is fixed once created, the upstream key is write-only and kept when left empty, and the baseline keeps its ratio and cannot be removed. Creation saves the provider and its models together. Edits preserve at least one stored model throughout. The administrator can test the draft, see each model’s result in order, and check the upstream key when all models reject authentication. When a later write fails, the dialog stays open as an edit of what was stored, and saving again finishes only what is left.
- The credential dialog names each custom model first, then gives it a model on one or more providers. The credential's providers are the providers those models reach: a newly reached provider joins the end of the order, a provider no longer reached leaves, and a default it held is cleared rather than submitting a value the credential would refuse. The operator reorders the providers and picks the default from them.
- Bounds, the expiration, cost ratios, and model names are checked in the page before a request is sent, so an impossible value is reported without a round trip.
- An edit offers no way to read or replace an issued plaintext; the only plaintext a credential ever shows is the one returned once by creation or rotation.
- Forms are compact field grids. A primary submit is content-sized, not stretched across leftover columns. On the narrow chrome breakpoint, a submit may fill the row.
- Sign-in is a centered, narrow card under the same chrome. It does not use a split marketing layout.
- The docs view is a stack of ordinary cards: the endpoint table, the examples, and the troubleshooting table, each with a section title. A route is shown with its method, path, credential header, and transport as plain text; an example is a monospace block that wraps and never scrolls the page sideways.

### Color

Roles, not a decorative palette. Ink on fill is the default; paper is the surface.

| Role | Value | Use |
| --- | --- | --- |
| Ink | `#1a211d` | Body text |
| Muted | `#5d6a63` | Meta, labels, inactive views |
| Line | `#d7dcd6` | Hairlines and control borders |
| Fill | `#f3f4f1` | Page background |
| Paper | `#fcfdfb` | Chrome, cards, fields |
| Control fill | `#f7f8f5` | Secondary buttons and table headers |
| Control ink | `#24352b` | Secondary button text |
| Accent | `#1d6b49` | Primary actions and the current view mark |
| Accent ink | `#154e35` | Current-view label |
| On accent | `#ffffff` | Text on a primary action |
| Inverse | `#173d2a` | One-time secret field |
| On inverse | `#effff4` | Text on inverse |
| Credential fill | `#e7f3e4` | One-time credential panel |
| Credential line | `#c3dcc0` | Credential panel edge |
| Danger | `#8d2e27` | Destructive actions and error text |
| Danger fill | `#fff8f7` | Destructive button |
| Danger line | `#e3c4bf` | Destructive button edge |
| Danger wash | `#fce8e5` | Error alert |
| Success | `#24593c` | Success text and live status |
| Success fill | `#e3f1e7` | Success alert and live chip |
| Success line | `#c2dfca` | Success alert edge |
| Warning | `#7c570e` | Incomplete or restart-pending |
| Warning fill | `#f7e9bc` | Warning chip |
| Enabled | `#20613f` | Enabled status |
| Enabled fill | `#d9efdf` | Enabled chip |
| Neutral | `#47584d` | Neutral chips |
| Neutral fill | `#e8ece6` | Neutral chip |
| Focus | `rgba(29, 107, 73, 0.14)` | Focus ring on paper |

Disabled controls fade to 58% opacity. Focus uses the accent edge plus the focus wash, not a new color.

### Type

System UI sans-serif at 13px, line-height 1.4. Identifiers, request IDs, and secrets use system monospace. Weights are 500, 600, and 700 only.

| Role | Size | Weight | Notes |
| --- | --- | --- | --- |
| Page title | 15px | 600 | Tight tracking |
| Section or entity title | 12px | 600 | |
| Body and table | 12px | 400 | |
| Lede, button, description | 11px | 500–600 | |
| Label, table header, badge | 10px | 600–700 | Headers and badges uppercase, slight tracking |

Do not add a display size above the page title. Do not load a webfont; the control plane must keep serving the page without a third-party font origin. In Chinese, table headers and badges are not uppercased and carry no letter-spacing. Chinese text uses the system interface font.

### Space and radius

A 4px grid: 4, 8, 12, 16, 20, 24, 32. Table rows and label gaps may use 6px when 4px is too tight and 8px is too loose.

- Card and filter padding: 12px
- Stacked cards: 8px apart
- Control height: 24px (28px for a full-width sign-in submit)
- Badge radius: 3px
- Control and card radius: 5px
- No drop shadow

### Motion and status

The only animation is a small indeterminate spinner while a session is checked. Status is a short uppercase chip: enabled, disabled, live, next start, incomplete. One-time secrets sit on inverse paper and must remain visually louder than ordinary fields. In Chinese the chip keeps its meaning and drops the uppercase treatment.

### Language

The page is shown in English or Chinese (`zh-CN`). The operator's choice is kept in the browser for this origin and applies on the next visit, including the sign-in screen. When no choice is stored, a browser language of `zh`, `zh-CN`, `zh-SG`, or `zh-Hans` selects Chinese. `zh-TW`, `zh-HK`, and `zh-Hant` stay on English. An explicit choice wins over the browser.

Switching language redraws the page immediately and does not call the control plane. Dates follow the selected language.

The page translates its own sentences: navigation, forms, validation, notices, status chips, role names, and the display names of known process settings. An unknown setting keeps the label returned by the API. Account names, provider names, identifiers, endpoints, protocol names, routes, methods, credential headers, and shell examples stay as written. API error text and request-log error text stay as stored or returned.

The language control offers `EN` and `中文`, each named in that word.

The docs view translates its section titles, notes, example titles, and troubleshooting sentences. The endpoint rows and the example commands stay the public contract.
