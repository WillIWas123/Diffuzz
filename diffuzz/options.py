import argparse, sys
from . import __version__
from urllib.parse import urlsplit, urlunsplit
from threading import BoundedSemaphore
from httpinsert.request import manual_request, raw_request
from httpinsert import find_insertion_points, Headers, RequestsTransport
import requests
from http.cookiejar import DefaultCookiePolicy
import logging

from diffuzz.output import Reporter


class ParseHeaders(argparse.Action):
    """
    Parsing headers from cli arguments
    """

    def __call__(self, parser, namespace, values, option_string=None):
        d = getattr(namespace, self.dest) or Headers()
        if values:
            for item in values:
                split_items = item.split(":", 1)
                key = split_items[0].strip()
                value = split_items[1]
                d.add(key, value.strip())
        setattr(namespace, self.dest, d)


VERBOSE_LEVEL = 15
def verbose(self, message, *args, **kwargs):
    if self.isEnabledFor(VERBOSE_LEVEL):
        self._log(VERBOSE_LEVEL, message, args, **kwargs)


class Options:
    """
    Adds multiple options for how the scanner should behave
    """

    def __init__(self):
        self.args = None
        self.req = None
        self.proxies={}
        self.get_args()
        self.lock = BoundedSemaphore(self.args.threads)

        # Setting up logger.
        # IMPORTANT: logs go to *stderr* so stdout carries only findings
        # (payloads / JSON). This makes piping clean, e.g.
        #   diffuzz ... -of payloads | sort -u
        #   diffuzz ... -of json     > findings.jsonl
        logging.addLevelName(VERBOSE_LEVEL, "VERBOSE")
        logging.Logger.verbose = verbose

        self.logger = logging.getLogger("DiffuzzLogger")
        log_level = logging.INFO
        if self.args.quiet:
            log_level = logging.ERROR
        elif self.args.debug:
            log_level = logging.DEBUG
        elif self.args.verbose:
            log_level = VERBOSE_LEVEL
        self.logger.setLevel(log_level)
        console_handler = logging.StreamHandler(sys.stderr)
        formatter = logging.Formatter('[%(levelname)s] %(message)s')
        console_handler.setFormatter(formatter)
        self.logger.handlers.clear()
        self.logger.addHandler(console_handler)

        # Shared, thread-safe sink for findings (stdout / file).
        self.reporter = Reporter(
            fmt=self.args.output_format,
            color=not self.args.no_color,
            output=self.args.output,
            logger=self.logger,
        )

    def get_args(self):
        parser = argparse.ArgumentParser(
            prog="diffuzz",
            description="An awesome web fuzzer",
        )
        target_parser = parser.add_argument_group("target")
        target_parser_2 = target_parser.add_mutually_exclusive_group(required=True)
        target_parser_2.add_argument("--url", "-u")
        target_parser_2.add_argument("--request", "--req", "-r", help="Specify a file containing a raw request for scanning")
        parser.add_argument("--version", action="version", version="Diffuzz " + __version__)
        parser.add_argument(
            "--wordlist",
            "-w",
            required=True,
            help='Specify wordlist to use',
        )
        request_parser = parser.add_argument_group("request")
        request_parser.add_argument("--method", "-m", default="GET")
        request_parser.add_argument("--header", nargs="+", action=ParseHeaders, default={})
        request_parser.add_argument("--body", "-b", default="", help="Specify content to be in the body of the request")
        request_parser.add_argument("--https", "--tls", action="store_true", default=False)
        request_parser.add_argument("--sni", default=None, help="Override the TLS SNI value (may contain FUZZ to fuzz the SNI)")
        request_parser.add_argument("--proxy", "-p")
        request_parser.add_argument("--threads", "-t", default=10, type=int)
        request_parser.add_argument(
            "--allow-redirects", "-ar", default=False, action="store_true", help="Specify if requests should follow redirects"
        )
        request_parser.add_argument("--verify", default=False, action="store_true", help="Verify SSL certificates")
        request_parser.add_argument("--disable-encoding", default=False, action="store_true",help="Disable default encoding of payloads")
        request_parser.add_argument("--preserve-framing", action="store_true", help="Preserve explicit Content-Length/Transfer-Encoding for malformed framing tests")
        # Waiting for urllib3 to release http 2 support
        # request_parser.add_argument("--version", default="HTTP/2")

        output_parser = parser.add_argument_group("output")
        output_parser.add_argument(
            "--output-format",
            "-of",
            choices=["pretty", "json", "payloads"],
            default="pretty",
            help=(
                "How to print findings: 'pretty' (human readable, default), "
                "'json' (one JSON object per line with full detail), "
                "'payloads' (just the triggering payload(s), one finding per line)"
            ),
        )
        output_parser.add_argument(
            "--json",
            "-j",
            dest="output_format",
            action="store_const",
            const="json",
            help="Shortcut for --output-format json",
        )
        output_parser.add_argument(
            "--payloads-only",
            "-po",
            dest="output_format",
            action="store_const",
            const="payloads",
            help="Shortcut for --output-format payloads (minimal: just the payloads)",
        )
        output_parser.add_argument(
            "--output",
            "-o",
            default=None,
            help="Write findings to a file instead of stdout (logs still go to stderr)",
        )
        output_parser.add_argument(
            "--no-color",
            action="store_true",
            default=False,
            help="Disable colored output (color is auto-disabled when piping)",
        )

        verbosity_parser = parser.add_argument_group("verbosisty")
        verbosity_parser.add_argument("--verbose", "-v", action="store_true", default=False)
        verbosity_parser.add_argument("--debug", "-d", action="store_true", default=False)
        verbosity_parser.add_argument(
            "--quiet",
            "-q",
            action="store_true",
            default=False,
            help="Suppress calibration/progress logs on stderr (only errors + findings)",
        )

        scan_parser = parser.add_argument_group("scan")
        scan_parser.add_argument("--timing", action="store_true", help="Also replay all jobs in an isolated serial timing phase")
        scan_parser.add_argument("--timing-threshold", type=float, default=500.0, help="Minimum repeatable timing difference in milliseconds")
        scan_parser.add_argument("--timing-cooldown", type=float, default=1000.0, help="Pause in milliseconds between timing trials")
        scan_parser.add_argument("--scan-query",default=False, action='store_true')
        scan_parser.add_argument("--scan-path",default=False,action='store_true')
        scan_parser.add_argument("--scan-headers",default=False,action='store_true')
        scan_parser.add_argument("--scan-body",default=False,action='store_true')
        scan_parser.add_argument("--scan-type",default="DualSniper", help="Specify which type of scan to perform (Sniper, DualSniper, PitchFork, DualPitchFork,  ClusterBomb, DualClusterBomb, BatteringRam, DualBatteringRam)")
        scan_parser.add_argument(
            "--sleep",
            "-s",
            default=0,
            type=int,
            help="Determines how long (ms) the scanner should sleep between each request during scan",
        )
        scan_parser.add_argument(
            "--calibration-sleep",
            "-cs",
            default=0,
            type=int,
            help="Determines how long (ms) the scanner should sleep between each request while calibrating",
        )
        scan_parser.add_argument("--timeout", type=float, default=8.0, help="Determines the timeout duration (s) for each request")
        scan_parser.add_argument(
            "--ignore-errors",
            "-ie",
            default=False,
            action="store_true",
            help="Ignore errors if any errors occurs during calibration",
        )

        analyzer_parser = parser.add_argument_group("analyzer")
        analyzer_parser.add_argument("--max-recalibrations", type=int, default=3,
                                     help="Maximum baseline retries per candidate before marking it inconclusive")
        analyzer_parser.add_argument(
            "--no-analyze-all",
            action="store_true",
            default=False,
            help="Make analyzer skip analyzing the body if the content length is static",
        )
        analyzer_parser.add_argument(
            "--num-calibrations", type=int, default=4, help="Specify how many requests should be sent during calibration"
        )
        analyzer_parser.add_argument(
            "--num-verifications", type=int, default=3, help="Specify how many times an endpoint should be verified/re-tested"
        )
        analyzer_parser.add_argument(
            "--max-baselines",
            type=int,
            default=5000,
            help=(
                "How many calibrated baselines to keep in memory. One is held per set "
                "of insertion points fuzzed together (so a Sniper over many params/headers "
                "accumulates one each). Each generation retains one calibration round; "
                "past the limit the least recently used are dropped, and "
                "a dropped one that comes back costs a fresh round of calibration. 0 disables "
                "eviction."
            ),
        )
        self.args = parser.parse_args()
        for name in ("threads", "num_calibrations"):
            if getattr(self.args, name) < 1:
                parser.error(name.replace("_", "-") + " must be positive")
        for name in ("num_verifications", "max_baselines", "max_recalibrations", "sleep", "calibration_sleep"):
            if getattr(self.args, name) < 0:
                parser.error(name.replace("_", "-") + " cannot be negative")
        if self.args.timeout <= 0:
            parser.error("timeout must be positive")
        if getattr(self.args, "timing_threshold", 1) <= 0 or getattr(self.args, "timing_cooldown", 0) < 0:
            parser.error("timing threshold must be positive and cooldown cannot be negative")
        self.set_args()

    def parse_request(self):
        """
        Reads a request from file and parses it to be used when sending requests.
        """
        with open(self.args.request, "rb") as f:
            data = f.read()
        scheme="http"
        if self.args.https or (self.args.url and self.args.url.startswith("https")):
            scheme="https"
        return raw_request(scheme,data)

    def set_args(self):
        """
        Used for processing misc options.
        """
        if self.args.proxy:
            self.proxies["http"]=self.args.proxy
            self.proxies["https"]=self.args.proxy
        if self.args.request:
            self.req=self.parse_request()
        else:
            parts = urlsplit(self.args.url)
            if parts.scheme not in ("http", "https") or not parts.hostname:
                raise ValueError("--url must be an absolute HTTP or HTTPS URL")
            scheme = "https" if self.args.https else parts.scheme
            url = urlunsplit(parts._replace(scheme=scheme, path=parts.path or "/", fragment=""))
            self.req = manual_request(scheme, self.args.method, parts.netloc, url, "HTTP/1.1",
                                      self.args.header, self.args.body.encode())
        if self.req is None:
            raise ValueError("Raw request must contain a Host header")
        self.req.framing = "preserve" if self.args.preserve_framing else "auto"
        if self.args.sni is not None:
            self.req.sni = self.args.sni

        # HTTPInsert owns the request's transport (and its session pool). Build a
        # pool sized to the thread count and disable cookie storage so a Set-Cookie
        # on one response can't leak state into later requests during the scan.
        transport = RequestsTransport(
            pool_size=self.args.threads,
            verify=self.args.verify,
            allow_redirects=self.args.allow_redirects,
        )
        for session in getattr(transport, "_sessions", []):
            session.cookies.set_policy(DefaultCookiePolicy(allowed_domains=[]))
        self.req.transport = transport
