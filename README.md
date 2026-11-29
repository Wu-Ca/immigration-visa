# K-1 Visa Tracker (local)

A private, local tracker for a U.S. K-1 fiancé(e) visa case. It walks the process stage by stage, checks your
dates against the rules, reviews uploaded documents, and answers questions from official sources.

**It is an organizing aid, not legal advice, and it can miss errors.** Confirm against current USCIS and
State Department instructions or consult an immigration attorney. "OK" means "no problem found by these checks".

## What stays on your computer, and what does not

Everything runs on `127.0.0.1` (this Mac only). Your files, answers, names and dates are stored encrypted
(Fernet, key in the macOS Keychain). Two things can leave: the encrypted copy synced to your private GitHub repo (see
*Sharing the case with your partner*), and **text you choose to send to OpenRouter**
(model `anthropic/claude-sonnet-5.5`) for an AI document review or an AI answer:

1. Names, birth dates, ID numbers, phones, emails and addresses are replaced with tokens locally. Redaction is best
   effort; it can miss initials, transliterated names, foreign addresses and odd scans. Add extra words to hide
   (cities, employers, relatives) in the names section.
2. You get a preview page showing the exact text. Nothing is sent until you tick a confirmation and press Send,
   and only that exact payload (checked by hash) can be sent, once.
3. The request asks OpenRouter to use only providers that declare they do not store or train on prompts.
   That is a request, not a guarantee, and OpenRouter itself receives the text.
4. Every call is listed on the Activity page (model, size, fingerprint; never content or your key).
   A daily cap (default 100) limits paid calls.

Searching the knowledge base and all rule/date/document checks are fully local.

## Setup

```bash
cd "Immigration Visa"
uv sync
# store your OpenRouter key in the Keychain (do not put it in a file):
security add-generic-password -a "$USER" -s k1-tracker-openrouter -w 'YOUR_KEY' -U
uv run python -m k1_tracker.kb install-model   # one-time download of the local search model (public, ~65 MB)
uv run python -m k1_tracker.kb refresh         # build the knowledge base from official sources
uv run k1-tracker                              # then open http://127.0.0.1:8765
```

Tesseract is needed for scanned documents (`brew install tesseract`).

## Sharing the case with your partner (sync)

The case syncs between laptops through this private GitHub repo. What goes into the repo is **encrypted case data
only**, in the `sync/` folder: your answers, names and dates of birth, uploaded documents, and saved AI reviews.
The encryption key is **never** in the repo. The knowledge base, the activity log, and your OpenRouter key stay on
each laptop. In the clear (not encrypted) are only document types, roles, file sizes, hashes and timestamps.

How it behaves:

- The app syncs when it starts, a few seconds after you change anything, every couple of minutes while it runs,
  and when you press **Sync now** in the sidebar. The sidebar shows "Synced 2 min ago" or "Not synced".
- Changes made by your partner show up on your side after the next sync and a page refresh.
- You can both edit at once. Different answers are merged field by field. If you both change the *same* answer at
  the same time, whoever syncs second keeps their value (the other is in git history).
- Offline is fine: changes stay local and go up when GitHub is reachable again.
- To turn it off on one laptop, start the app with `K1_SYNC_ENABLED=false`.

### Setting up the second laptop

```bash
git clone https://github.com/Wu-Ca/immigration-visa.git "Immigration Visa"
cd "Immigration Visa"
uv sync
uv run python -m k1_tracker.secrets import-key '<the key>'   # BEFORE the first start; see below
security add-generic-password -a "$USER" -s k1-tracker-openrouter -w 'THEIR_OPENROUTER_KEY' -U
uv run python -m k1_tracker.kb install-model
uv run python -m k1_tracker.kb refresh
uv run k1-tracker
```

The same encryption key must be on both laptops. On the first laptop run
`uv run python -m k1_tracker.secrets export-key` and send the result over a private channel (Signal, AirDrop, in
person). **Never** commit it, email it, or paste it in a chat that is not private. Without the key the synced data
cannot be read, and the app will say so instead of creating a new one. Each person uses their own GitHub login that
has access to the repo (private repo, add your partner as a collaborator).

Anyone who gets both the repo and the key can read the case, so protect both: GitHub two-factor on, FileVault on.

## Back up your encryption key

If the Keychain item is lost, encrypted data cannot be read and the app will refuse to create a new key.
Back up the key once: `uv run python -m k1_tracker.secrets export-key` (store it somewhere safe, offline).
Restore with `... import-key <key>`. Also keep Time Machine or FileVault on: the SQLite file holds hashes,
document types, roles, sizes and timestamps in the clear (names, dates, filenames and extracted text are encrypted).

## Knowledge base

`python -m k1_tracker.kb refresh` fetches USCIS, eCFR and Cornell LII pages (robots.txt honored, 2 s between
requests, content checked against expected phrases so a broken scrape is rejected). The State Department site
blocks automated access, so those pages are not included and the consular checklist items are marked
**unverified**. Save a page as PDF into `data/inbox/` and run `python -m k1_tracker.kb inbox` to add it.

## Development

```bash
uv run pytest --cov=k1_tracker     # ~310 tests
uv run ruff check src tests
```

Rules live in `src/k1_tracker/rules/k1.yaml` and each cites a source key in the knowledge base. A test fails if a
"verified" rule cites a source that is not in `kb/sources.yaml`.

## Known limits

- Rules cover the K-1 path through I-485 and I-751 as described in the ingested sources; they are not exhaustive.
- Deadlines follow the sources literally. For example, USCIS gives no fixed I-485 filing date, so none is invented.
- Only one case, one local user, no login (any process on this Mac can reach the page while it runs).
- Handwritten signatures and photo framing cannot be verified.
