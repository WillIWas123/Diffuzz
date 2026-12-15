from diffuzz.options import Options
from diffuzz.scan_types import (Sniper, DualSniper, BatteringRam, DualBatteringRam,
                                PitchFork, DualPitchFork, ClusterBomb, DualClusterBomb)
from httpinsert import find_insertion_points


SCAN_TYPES = {
    "sniper": Sniper,
    "dualsniper": DualSniper,
    "pitchfork": PitchFork,
    "dualpitchfork": DualPitchFork,
    "clusterbomb": ClusterBomb,
    "dualclusterbomb": DualClusterBomb,
    "batteringram": BatteringRam,
    "dualbatteringram": DualBatteringRam,
}


def discover_insertion_points(options):
    """
    Decide what to fuzz.

    A FUZZ marker anywhere wins outright (manual mode). Otherwise the --scan-*
    flags select locations; with none given, every default insertion point is
    used. `default=True` restricts each location to its value points (not key
    names or the new-param slot); Path is scanned in full (`default=False`)
    because a path has no distinct value slot.
    """
    # Manual (FUZZ) points are default=False, so they must be requested without
    # the default filter or none are ever returned.
    insertion_points = find_insertion_points(options.req, location="Manual")
    if insertion_points:
        return insertion_points

    if options.args.scan_path:
        insertion_points.extend(find_insertion_points(options.req, default=False, location="Path"))
    if options.args.scan_query:
        insertion_points.extend(find_insertion_points(options.req, default=True, location="Query"))
    if options.args.scan_headers:
        insertion_points.extend(find_insertion_points(options.req, default=True, location="Headers"))
    if options.args.scan_body:
        insertion_points.extend(find_insertion_points(options.req, default=True, location="Body"))
    if not (options.args.scan_path or options.args.scan_query
            or options.args.scan_headers or options.args.scan_body):
        insertion_points.extend(find_insertion_points(options.req, default=True))
    return insertion_points


def main():
    options = Options()

    insertion_points = discover_insertion_points(options)
    if not insertion_points:
        options.logger.warning("No insertion points found!")
        options.reporter.close()
        return 2

    scan_cls = SCAN_TYPES.get(options.args.scan_type.lower())
    if scan_cls is None:
        raise NotImplementedError(f"Scan type '{options.args.scan_type}' is not implemented")
    fuzzer = scan_cls(options)

    options.logger.info(
        f"Starting {fuzzer.scan_type} scan: "
        f"{len(insertion_points)} insertion point(s), {options.args.threads} threads, "
        f"output={options.args.output_format}"
    )
    try:
        fuzzer.scan(insertion_points)
    except KeyboardInterrupt:
        fuzzer.stop = True
    finally:
        options.reporter.summary(fuzzer.failed, fuzzer.inconclusive, fuzzer.stop)
        options.reporter.close()
        options.req.transport.close()
    return 2 if fuzzer.failed or fuzzer.inconclusive or fuzzer.stop else 0


if __name__ == "__main__":
    raise SystemExit(main())
