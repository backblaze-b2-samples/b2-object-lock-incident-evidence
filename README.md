# b2-object-lock-incident-evidence

Tamper-evident WORM storage for robot incident evidence: a Python CLI (boto3) that seals the
video clips and telemetry from an incident window with S3 Object Lock retention or a legal
hold, locks the training dataset release and model version behind the robot's model in a
provenance manifest, and reports every logged read of that evidence from bucket access logs.
It stores its data in [Backblaze B2 Cloud Storage](https://www.backblaze.com/sign-up/ai-cloud-storage?utm_source=github&utm_medium=referral&utm_campaign=ai_artifacts&utm_content=b2ai-object-lock-incident-evidence) through boto3 and the S3-compatible API.

## Install the CLI

This sample CLI is distributed separately from the official `b2` CLI.

With Python 3.11+ and [uv](https://docs.astral.sh/uv/), install directly from GitHub.
uv puts `b2-incident-evidence` on your PATH without a local clone.

```bash
uv tool install git+https://github.com/backblaze-b2-samples/b2-object-lock-incident-evidence
```

If uv reports that its executable directory is missing from PATH, run `uv tool update-shell`.

Update with `uv tool upgrade b2-object-lock-incident-evidence` or remove with
`uv tool uninstall b2-object-lock-incident-evidence`.

Try it without installing with
`uvx --from git+https://github.com/backblaze-b2-samples/b2-object-lock-incident-evidence b2-incident-evidence -h`.

Set the `B2_*` variables in your shell or keep them in a `.env` in the directory you run
from. Shell variables take precedence. See [Before you start](#before-you-start) for the
settings and permissions.

## Quick start

You need Python 3.11+, [uv](https://docs.astral.sh/uv/), a B2 bucket **with Object Lock
enabled** and an application key for it (see [Before you start](#before-you-start)).

```bash
git clone https://github.com/backblaze-b2-samples/b2-object-lock-incident-evidence.git
cd b2-object-lock-incident-evidence
make setup
make install   # editable install so code edits take effect immediately
cp .env.example .env   # then fill in your B2 values
b2-incident-evidence demo
```

From the clone, use `uv run b2-incident-evidence demo` to run without a global install.

The demo prints its B2 key prefix first. It defaults to
`incident-evidence-demo/<UTC timestamp>/` or takes a fresh prefix via `--prefix`.
It uploads the synthetic bundle, seals one incident in **governance** mode for 2 minutes
with a legal hold, tries to delete, shorten and overwrite a locked version, releases the
hold, reads everything back and prints the evidence report.

Follow the [walkthrough](docs/walkthrough.md) to run each step yourself.

## Commands

In the examples below, set `P` to your B2 key prefix ending in `/` and set `START` and
`END` to ISO 8601 timestamps with a time zone for the incident window.

| Subcommand | Purpose | Example |
|---|---|---|
| `stage-examples` | Upload the synthetic bundle from the clone, or supply a bundle with `--examples PATH`. | `b2-incident-evidence stage-examples --prefix "$P"` |
| `select` | Preview clips and telemetry that overlap the window. | `b2-incident-evidence select --prefix "$P" --robot robot-07 --start "$START" --end "$END"` |
| `seal` | Copy and lock the evidence, pin its provenance, and write the manifest. | `b2-incident-evidence seal --prefix "$P" --incident INC-0042 --robot robot-07 --start "$START" --end "$END" --model pick-policy/1.4.0 --retain-for 2m` |
| `hold` | Place or release a legal hold on the sealed versions. | `b2-incident-evidence hold --prefix "$P" --incident INC-0042 --off` |
| `read` | Download and verify every object in the manifest. | `b2-incident-evidence read --prefix "$P" --incident INC-0042` |
| `report` | Write the manifest, lock status and logged reads to a report. | `b2-incident-evidence report --prefix "$P" --incident INC-0042` |
| `audit` | Check for this machine's reads after access logs arrive. | `b2-incident-evidence audit --prefix "$P" --incident INC-0042` |
| `cleanup` | Delete the recorded versions this CLI wrote after retention expires. | `b2-incident-evidence cleanup --prefix "$P" --wait` |
| `demo` | Run the full demo from a clone with the synthetic bundle. | `b2-incident-evidence demo` |

Run `b2-incident-evidence <command> -h` for all options. Run audit and cleanup from the
same directory as the original commands so they can find the local receipt and ledger.

| Make target | Purpose |
|---|---|
| `make setup` | Install project and test dependencies into the clone's virtual environment. |
| `make install` | Install the editable CLI on your PATH. |
| `make demo` | Run the demo, optionally with `PREFIX="$P"`. |
| `make audit PREFIX="$P"` | Check for the demo's logged reads. |
| `make report PREFIX="$P"` | Refresh the demo's evidence report. |
| `make cleanup PREFIX="$P"` | Delete the demo's recorded versions. Add `WAIT=1` to wait for retention. |
| `make test` | Run unit tests and, with B2 credentials, integration tests. Set `TEST_PREFIX` for the integration test or let it generate a fresh `incident-evidence-test/<UTC timestamp>/` prefix. |

## Expected output

The demo starts with `Demo prefix: <prefix> (upload, seal, check, read back, report)`
on stderr. The final report appears on stdout:

```text
Evidence report <report-id> for incident INC-20261201-robot-07
  robot robot-07, window 2026-12-01T10:15:25Z to 2026-12-01T10:15:55Z
  model pick-policy/1.4.0 trained on pick-dataset/v3
  manifest sha256 <manifest SHA-256> (source: B2)
  sealed versions (15; incident paths relative to incidents/INC-20261201-robot-07/):
    clip      fleet/robot-07/2026-12-01/cam-front_101520-101530.avi locked (governance until <UTC time>)
    telemetry fleet/robot-07/2026-12-01/telemetry_101520-101530.jsonl locked (governance until <UTC time>)
    clip      fleet/robot-07/2026-12-01/cam-front_101530-101540.avi locked (governance until <UTC time>)
    telemetry fleet/robot-07/2026-12-01/telemetry_101530-101540.jsonl locked (governance until <UTC time>)
    clip      fleet/robot-07/2026-12-01/cam-front_101540-101550.avi locked (governance until <UTC time>)
    telemetry fleet/robot-07/2026-12-01/telemetry_101540-101550.jsonl locked (governance until <UTC time>)
    clip      fleet/robot-07/2026-12-01/cam-front_101550-101600.avi locked (governance until <UTC time>)
    telemetry fleet/robot-07/2026-12-01/telemetry_101550-101600.jsonl locked (governance until <UTC time>)
    dataset   releases/pick-dataset/v3/dataset_card.json         locked (governance until <UTC time>)
    dataset   releases/pick-dataset/v3/train-00000.jsonl         locked (governance until <UTC time>)
    dataset   releases/pick-dataset/v3/train-00001.jsonl         locked (governance until <UTC time>)
    model     models/pick-policy/1.4.0/config.json               locked (governance until <UTC time>)
    model     models/pick-policy/1.4.0/policy-weights.bin        locked (governance until <UTC time>)
    model     models/pick-policy/1.4.0/training.json             locked (governance until <UTC time>)
    manifest  manifest.json                                      locked (governance until <UTC time>)
  unsealed versions under the incident prefix (the sealed versions are unchanged):
    fleet/robot-07/2026-12-01/cam-front_101520-101530.avi (<bytes> bytes, written <UTC time>)
  logged reads (best effort): 0 from 0 log object(s), newest delivered none yet
  report written to reports/incidents/INC-20261201-robot-07/<report-id>.json
  local copy: .local/reports/<report-id>.json

Object Lock checks on a sealed clip:
  delete_locked_version  refused (AccessDenied)
  shorten_retention      refused (AccessDenied)
  bypass_governance      refused by the CLI's safety check (no bypass request is ever sent)
  overwrite              new version created; sealed version unchanged (sha256 matches)
Read back through the CLI: 14 of 14 objects match the manifest (size and sha256)
Legal hold released on 15 version(s); retention (governance) until <UTC time>

Next:
  b2-incident-evidence audit --prefix <prefix> --incident INC-20261201-robot-07  # after access logs arrive
  b2-incident-evidence cleanup --prefix <prefix>  # after <UTC time>, or add --wait
```

Zero logged reads are expected right after the demo because B2 delivers access logs
asynchronously. Run the audit later to check for the reads this machine made.

## Clean up

Set `P` to the prefix printed by the demo and run from the same directory.

```bash
b2-incident-evidence cleanup --prefix "$P" --wait
```

Cleanup releases any legal holds the CLI placed and deletes exactly the object versions
it wrote under that prefix, using the ledger in `.local/ledger/`. With `--wait`, it waits
for retention to expire. Otherwise it reports when to rerun for any versions still locked.

## Before you start

The owner of the B2 account sets these up once; the CLI never creates or changes buckets,
keys or bucket settings.

1. **Evidence bucket with Object Lock.** In the B2 web console, create a private bucket and
   enable Object Lock (B2 turns on versioning with it). No default retention is needed: the
   CLI sets retention per object. Use a dedicated bucket for tests.
2. **Access logs (for the read audit).** Create a second private bucket in the same region,
   without Object Lock, and in the evidence bucket's settings enable
   [Access Logs](https://www.backblaze.com/docs/cloud-storage-bucket-access-logs) to it with
   the prefix `access-logs/` and the default (non date-based) key format. The S3
   `PutBucketLogging` call does the same; this CLI does not make it.
3. **Application keys.** Either:
   - web console (least privilege): a **Read and Write** key restricted to the evidence
     bucket (`B2_APPLICATION_KEY_ID` / `B2_APPLICATION_KEY`; it includes the file retention
     and legal hold capabilities) and a **Read Only** key restricted to the log bucket
     (`B2_LOG_APPLICATION_KEY_ID` / `B2_LOG_APPLICATION_KEY`); or
   - [b2 CLI](https://www.backblaze.com/docs/cloud-storage-command-line-tools): one key for
     both buckets, and leave `B2_LOG_APPLICATION_KEY_ID` / `B2_LOG_APPLICATION_KEY`
     commented out:

     ```bash
     b2 key create --bucket <evidence-bucket> --bucket <log-bucket> evidence-sample \
       listBuckets,listFiles,readFiles,writeFiles,deleteFiles,readFileRetentions,writeFileRetentions,readFileLegalHolds,writeFileLegalHolds,readBucketRetentions
     ```

   The CLI never needs `bypassGovernance`; it refuses to send that header even when the key
   has it.

Set the key pair, `B2_BUCKET_NAME` and `B2_REGION` (for example
`us-west-004`, from the bucket's S3 endpoint). For the read audit, uncomment and set
`B2_LOG_BUCKET_NAME`, and the `B2_LOG_*` key pair if you made a separate log key. Optional
lines you do not use can stay commented out or be removed.

## Use it on your own data

The CLI expects this layout under `--prefix` (default: the bucket root):

```text
fleet/<robot>/<YYYY-MM-DD>/<stream>_<HHMMSS>-<HHMMSS>.<ext>   clips and telemetry, UTC times
releases/<dataset>/v<n>/...                                   dataset releases
models/<model>/<version>/...  (+ training.json naming the release, or pass --dataset)
```

```bash
# Seal: one command (governance retention for 30 days plus a legal hold while the case is open)
b2-incident-evidence seal --incident INC-0042 --robot robot-07 \
  --start 2026-12-01T10:15:25Z --end 2026-12-01T10:15:55Z \
  --model pick-policy/1.4.0 --retain-for 30d --legal-hold

# Report: one command (manifest, lock status, logged reads), later and as often as needed
b2-incident-evidence report --incident INC-0042
```

**Compliance mode** is available as `--mode compliance --confirm-compliance`. Compliance
retention cannot be shortened or removed by anyone, the account owner included, until it
expires, and the object cannot be deleted before then. Without `--confirm-compliance` the CLI
refuses, before anything is sent. The tests and the demo never use compliance mode.

## How it works

1. **Select**: `list_objects_v2` on `fleet/<robot>/<date>/` for each day in the window; a
   segment is chosen when its `HHMMSS-HHMMSS` range overlaps the window.
2. **Seal**: each chosen object is read with `get_object` (SHA-256 computed while streaming)
   and written to `incidents/<id>/fleet/...` with `put_object` carrying
   `ObjectLockMode=GOVERNANCE`, `ObjectLockRetainUntilDate` and/or
   `ObjectLockLegalHoldStatus=ON`. Those writes always carry `Content-MD5`: with
   `request_checksum_calculation="when_required"`, B2 drops a locked PutObject that has no
   `Content-MD5`, so the client refuses to send one.
3. **Lock the provenance**: the model's `training.json` names the dataset release. Every
   object under `models/<model>/<version>/` and `releases/<dataset>/v<n>/` is pinned by
   version id and SHA-256 and locked in place with `put_object_retention` (an existing longer
   retention is kept, never shortened) and `put_object_legal_hold`.
4. **Manifest last**: `incidents/<id>/manifest.json` lists every object with role, version
   id, size, SHA-256 and source, and is itself locked. An interrupted seal leaves no
   manifest, so nothing half-written is ever presented as sealed.
5. **Read**: `read` downloads each object by version id and verifies size and SHA-256. It
   trusts only the oldest manifest version carrying Object Lock, so a later overwrite of
   `manifest.json` cannot replace the record.
6. **Report**: `head_object`, `get_object_retention` and `get_object_legal_hold` on every
   sealed version; `list_object_versions` flags any unsealed version under the incident; the
   delivered access logs are parsed (both `REST.GET.OBJECT` and `REST.S3_GET_OBJECT`
   spellings) and every read of the incident's keys is listed. The report goes to
   `reports/incidents/<id>/<report-id>.json` and `.local/reports/`.

Every boto3 client is built in `incident_evidence/storage.py`: the B2 S3 endpoint for
`B2_REGION`, user agent `b2ai-object-lock-incident-evidence`, and both checksum settings set
to `when_required`.

## Object Lock and audit checks

The demo and real-B2 tests use a dedicated Object Lock test bucket with a 2-minute
governance retention.

| Check | Result |
|---|---|
| `delete_object` on a locked version (no bypass header) | refused, `AccessDenied` |
| `put_object_retention` with an earlier date | refused, `AccessDenied` |
| Request with the governance bypass header | refused by the client's safety check before sending; the demo shows the check on a local probe and never builds a bypass request for B2 |
| Overwrite of a sealed key | B2 creates a new version; the sealed version reads back with the same SHA-256 and the report flags the new one |
| Legal hold ON at seal, then OFF | both read back on all 15 versions with `get_object_legal_hold` |
| `hold --off` on one incident while another incident was sealed with retention only (B2 answers `ObjectLockConfigurationNotFoundError` for its legal hold) | treated as "no hold"; the release succeeds and reads back OFF |
| `hold --off` on one incident while a second open incident links the same model and dataset versions | the 6 shared versions stay ON; the incident's own clips, telemetry and manifest go OFF |
| Read back through the CLI | 14 of 14 objects match the manifest in size and SHA-256; the manifest's own SHA-256 matches the seal receipt |
| Cleanup after retention | every version the run wrote deleted; 0 versions and 0 delete markers left under the prefix |
| Delayed second pass (`audit`) on real access logs | once the logs contain all 14 reads from `read`, the audit reports `FOUND` |
| Locked PutObject without `Content-MD5` (with `when_required` checksums) | B2 closes the connection and writes nothing; the CLI now refuses to send such a request |

`make test` runs the real-B2 integration tests when credentials are set and waits for
retention before cleaning up. Run `audit` separately after the access logs arrive.

## When to use it

- You must show later that incident video, telemetry, and the exact dataset and model
  version behind a robot's behaviour were not changed after the incident.
- You want a legal hold on evidence while an investigation is open, and time-based retention
  after it closes.
- You want a best-effort list of who read the evidence, joined to the objects it protects.

## When not to use it

- You need a complete, guaranteed audit trail of every access: access logs are best effort
  and can be late, incomplete or duplicated. Use them as evidence of reads, not proof of no
  reads.
- You cannot dedicate an Object Lock bucket, or you need to delete data on demand: retention
  blocks deletion until it expires.
- Objects larger than 5 GB: this sample uses single-part uploads.

## Limits

- Segment selection relies on the `<stream>_HHMMSS-HHMMSS.<ext>` naming in UTC; other
  objects in the folder are skipped and counted.
- Copies go through the machine running the CLI (download, then upload), up to 5 GB each.
- The access-log reader expects the non date-based key format under one prefix
  (`--log-prefix`, default `access-logs/`) and reads at most `--max-log-files` objects.
- Requesters from the access logs appear only as stable pseudonyms (`requester-<hash>`), on
  the console and in the report file; raw key ids and IPs go into the report file only with
  `--keep-identities`. Report files keep object version ids, which pin the evidence;
  `--redact` drops them too, for sharing a report.
- No video processing, no web UI, and no legal or regulatory claim about the evidence.

## FAQ

**Why did "logged reads" show 0?** Access logs arrive with a delay (most within a few hours).
Run `b2-incident-evidence audit` or `b2-incident-evidence report` later with the same prefix and incident.

**Can I remove governance retention early?** Only a key with `bypassGovernance` can, by
sending a bypass header. This CLI never sends it; use the B2 console or another tool if your
policy allows it.

**What if a seal is interrupted?** No manifest is written, so the incident is not sealed.
Rerun `seal`; the earlier partial copies are recorded in the local ledger.

**Two incidents link the same model version. What happens to its legal hold?** Holds
belong to object versions, so both incidents hold the same dataset and model versions.
`hold --off` keeps the hold on any shared version that another incident with an active
manifest hold still needs, and says so. (`cleanup`, which is for demo and test prefixes
only, releases every hold the CLI placed under its prefix.)

**Where is the seal receipt?** `.local/receipts/` keeps the manifest version, its SHA-256 and
the reads this machine made; `read` and `report` check the manifest against it.

## Related

- [b2-ai-data-provider-reference-architectures](https://github.com/backblaze-b2-samples/b2-ai-data-provider-reference-architectures):
  its dataset release CLI sets Object Lock retention on releases; this sample adds legal
  holds, incident sealing and the read audit from bucket access logs.

## License

MIT, see [LICENSE](LICENSE). Third-party packages: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
Media: [ASSETS.md](ASSETS.md).
