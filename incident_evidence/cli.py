"""Seal robot incident evidence in a B2 Object Lock bucket and report on it.

Commands (run `b2-incident-evidence <command> -h` for options):
  stage-examples  upload the synthetic bundle in examples/ as fleet, release and model data
  select          list the clips and telemetry that fall in an incident window (read-only)
  seal            copy them to incidents/<id>/, lock them and the provenance, write the manifest
  hold            place (--on) or release (--off) a legal hold on a sealed incident
  read            download a sealed incident and verify every object against the manifest
  report          write the evidence report: manifest, lock status and logged reads
  audit           delayed check: the report lists the reads this machine made
  cleanup         delete exactly the versions this CLI wrote under a prefix, after retention
  demo            the whole flow on the synthetic bundle, in governance mode for 2 minutes
"""
import argparse
import json
import os
import signal
import sys

import botocore.exceptions

from . import cleanup as cleanup_mod
from . import config, demo, evidence, naming, report, storage
from .errors import ConfigError, EvidenceError, SafetyRefusal, translate
from .progress import Progress, human_bytes

PENDING_EXIT = 75


def build_parser():
    p = argparse.ArgumentParser(prog="b2-incident-evidence", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--quiet", action="store_true", help="no progress on stderr")
    sub = p.add_subparsers(dest="command", required=True)

    def add(name, help_text):
        sp = sub.add_parser(name, help=help_text, description=help_text)
        sp.add_argument("--prefix", default="",
                        help="key prefix that holds fleet/, releases/, models/, incidents/ and "
                             "reports/ (default: bucket root)")
        return sp

    sp = add("stage-examples", "upload examples/ (synthetic fleet, release and model data)")
    sp.add_argument("--examples", default=demo.EXAMPLES, help="bundle directory")

    for name, text in (("select", "list the clips and telemetry in an incident window"),
                       ("seal", "seal an incident: copy, lock, link provenance, write manifest")):
        sp = add(name, text)
        sp.add_argument("--robot", required=True, help="robot id, as in fleet/<robot>/")
        sp.add_argument("--start", required=True, help="window start, ISO 8601 with zone")
        sp.add_argument("--end", required=True, help="window end, ISO 8601 with zone")
        if name == "seal":
            sp.add_argument("--incident", required=True, help="incident id")
            sp.add_argument("--model", required=True, help="NAME/VERSION under models/")
            sp.add_argument("--dataset", help="NAME/vN under releases/ (default: from the "
                                              "model's training.json)")
            sp.add_argument("--retain-for", help="retention length, for example 2m or 30d")
            sp.add_argument("--retain-until", help="retention date, ISO 8601 with zone")
            sp.add_argument("--legal-hold", action="store_true",
                            help="also place a legal hold (until `hold --off`)")
            sp.add_argument("--mode", choices=("governance", "compliance"), default="governance",
                            help="retention mode (default governance)")
            sp.add_argument("--confirm-compliance", action="store_true",
                            help="required with --mode compliance: nobody, including the "
                                 "account owner, can shorten or remove it")

    sp = add("hold", "place or release a legal hold on every sealed version")
    sp.add_argument("--incident", required=True)
    g = sp.add_mutually_exclusive_group(required=True)
    g.add_argument("--on", dest="on", action="store_true")
    g.add_argument("--off", dest="on", action="store_false")

    sp = add("read", "download a sealed incident and verify it against the manifest")
    sp.add_argument("--incident", required=True)
    sp.add_argument("--out", default=None, help="download directory (default .local/downloads/"
                                                "<incident>)")

    for name, text in (("report", "write the evidence report"),
                       ("audit", "check that the report lists the reads this machine made")):
        sp = add(name, text)
        sp.add_argument("--incident", required=True)
        sp.add_argument("--log-prefix", default="access-logs/",
                        help="prefix of the access-log objects in B2_LOG_BUCKET_NAME")
        sp.add_argument("--max-log-files", type=int, default=5000)
        sp.add_argument("--redact", action="store_true",
                        help="also drop version ids from the report (for sharing it)")
        sp.add_argument("--keep-identities", action="store_true",
                        help="keep raw requester key ids and IPs from the access logs in the "
                             "report file (default: pseudonyms only)")
        sp.add_argument("--json", action="store_true", help="print the report JSON to stdout")

    sp = add("cleanup", "delete the versions this CLI wrote under --prefix, after retention")
    sp.add_argument("--wait", action="store_true", help="wait for retention to expire first")

    sp = sub.add_parser("demo", help="run the whole flow on the synthetic bundle")
    sp.add_argument("--prefix", help="nonempty B2 key prefix ending in '/' "
                                     "(default: incident-evidence-demo/<UTC timestamp>/)")
    return p


def run(args, progress):
    if args.command == "demo":
        demo.check_examples(demo.EXAMPLES)
    elif args.command == "stage-examples":
        demo.check_examples(args.examples)
    cfg = config.from_env()
    if args.command == "demo":
        prefix = demo.new_prefix("demo") if args.prefix is None else args.prefix
        results = demo.run(cfg, prefix, progress)
        print(demo.render(results))
        return 0
    prefix = naming.check_prefix(args.prefix)
    allow_compliance = getattr(args, "mode", None) == "compliance"
    if allow_compliance and not args.confirm_compliance:
        raise SafetyRefusal("--mode compliance needs --confirm-compliance: compliance retention "
                            "cannot be shortened or removed by anyone until it expires")
    client = storage.evidence_client(cfg, allow_compliance=allow_compliance)

    if args.command == "stage-examples":
        n = evidence.stage_examples(cfg, client, prefix, args.examples, progress)
        print("Uploaded %d files under %s" % (n, prefix or "the bucket root"))
    elif args.command in ("select", "seal"):
        start = naming.parse_time(args.start, "--start")
        end = naming.parse_time(args.end, "--end")
        robot = naming.check_id(args.robot, "--robot")
        if args.command == "select":
            if end <= start:
                raise ConfigError("--end must be after --start")
            chosen, unnamed = evidence.select(client, cfg.bucket, prefix, robot, start, end)
            for o in chosen:
                print("%-9s %s  %s  %s" % (o["kind"], naming.iso(o["start"]), human_bytes(o["Size"]),
                                           o["Key"][len(prefix):]))
            print("%d object(s) in the window%s" % (len(chosen), (", %d skipped (no time range "
                                                                  "in the name)" % unnamed)
                                                     if unnamed else ""))
            return 0
        if args.retain_for and args.retain_until:
            raise ConfigError("use --retain-for or --retain-until, not both")
        model, version = naming.parse_model(args.model)
        receipt = evidence.seal(
            cfg, client, prefix, naming.check_id(args.incident, "--incident"), robot, start, end,
            model, version, mode=args.mode,
            retain_for=naming.parse_duration(args.retain_for) if args.retain_for else None,
            retain_until=naming.parse_time(args.retain_until, "--retain-until")
            if args.retain_until else None,
            legal_hold=args.legal_hold,
            dataset=naming.parse_dataset(args.dataset) if args.dataset else None,
            progress=progress)
        m = receipt["manifest"]
        print("Sealed incident %s: %d objects, manifest sha256 %s"
              % (m["incident"], len(m["objects"]), receipt["manifest_sha256"]))
        print("Lock: %s%s" % ("%s until %s" % (m["lock"]["mode"].lower(), m["lock"]["retain_until"])
                              if m["lock"]["retain_until"] else "no retention",
                              ", legal hold ON" if m["lock"]["legal_hold"] else ""))
    elif args.command == "hold":
        n, kept = evidence.hold(cfg, client, prefix,
                                naming.check_id(args.incident, "--incident"), args.on, progress)
        print("Legal hold %s on %d version(s)%s" % (
            "ON" if args.on else "OFF", n,
            "; kept ON on %d shared version(s) held by another open incident" % kept
            if kept else ""))
    elif args.command == "read":
        incident = naming.check_id(args.incident, "--incident")
        out = args.out or os.path.join(".local", "downloads", incident)
        res = evidence.read(cfg, client, prefix, incident, out, progress)
        print("Verified %d of %d objects against the manifest (sha256 %s); files in %s"
              % (sum(o["verified"] for o in res["objects"]), len(res["objects"]),
                 res["manifest_sha256"], out))
    elif args.command in ("report", "audit"):
        incident = naming.check_id(args.incident, "--incident")
        rep = report.build(cfg, client, storage.log_client(cfg), prefix, incident,
                           log_prefix=args.log_prefix, max_log_files=args.max_log_files,
                           redact=args.redact, keep_identities=args.keep_identities,
                           progress=progress)
        if args.json:
            print(json.dumps({k: v for k, v in rep.items() if not k.startswith("_")},
                             indent=2, sort_keys=True, default=str))
        else:
            print(report.summary(rep))
        if args.command == "audit":
            state, found, missing = report.audit_reads(rep, prefix, incident)
            print("Delayed read check: %s (%d found, %d not yet in the logs)"
                  % (state.upper(), len(found), len(missing)))
            if state == "pending":
                print("  Some reads are not in the delivered access logs yet; B2 delivers most "
                      "within a few hours. Rerun this command later.")
                return PENDING_EXIT
            if state == "missing":
                print("  Logs delivered more than 3 hours after these reads still do not list "
                      "them. Delivery is best effort, so they may be lost.")
                return 6
            if state in ("not-checked", "nothing-to-check"):
                return 2 if state == "not-checked" else 0
    elif args.command == "cleanup":
        res = cleanup_mod.cleanup(cfg, client, prefix, args.wait, progress)
        print("Cleanup: deleted %d version(s), released %d legal hold(s), %d still locked%s"
              % (res["deleted"], res["released"], res["locked"],
                 (" (retry after %s)" % res["retry_after"]) if res.get("retry_after") else ""))
        if res["locked"]:
            return PENDING_EXIT
    return 0


def main(argv=None):
    args = build_parser().parse_args(argv)
    progress = Progress(quiet=args.quiet)
    config.load_dotenv()
    try:
        return run(args, progress)
    except EvidenceError as e:
        progress.done()
        print("error (%s): %s" % (e.label, e), file=sys.stderr)
        return e.exit_code
    except (botocore.exceptions.BotoCoreError, botocore.exceptions.ClientError) as e:
        progress.done()
        err = translate(e, args.command)
        print("error (%s): %s" % (err.label, err), file=sys.stderr)
        return err.exit_code
    except KeyboardInterrupt:
        progress.done()
        print("interrupted: nothing half-written is trusted (the manifest is written last); "
              "rerun the command, and `cleanup` removes what this run wrote", file=sys.stderr)
        return 128 + signal.SIGINT


if __name__ == "__main__":
    sys.exit(main())
