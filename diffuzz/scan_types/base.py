"""Shared scan execution with bounded queues, immutable baseline generations,
visible failures, and an optional serial phase for timing verification.

Attack classes define only how a wordlist produces jobs. Content comparisons
use one baseline generation throughout confirmation; drift retries are bounded.
"""

from httpdiff import Response
from diffuzz.baselines import Baseline

from collections import OrderedDict
from threading import Thread, Lock
import queue
import random
import string
import time
from urllib.parse import quote, unquote

from diffuzz.output import build_result, response_fields


def _random_value(lo=3, hi=50):
    return ''.join(random.choices(string.ascii_uppercase + string.digits,
                                  k=random.randint(lo, hi)))


class BaseFuzzer:
    def __init__(self, options):
        self.stop = False
        self.options = options
        self.reporter = options.reporter

        # One baseline per set of insertion points fuzzed together, keyed by the
        # tuple of points. Every entry contains bounded calibration history, so
        # a scan that touches many keys (a Sniper over dozens of params) stays
        # bounded. Guarded by baselines_lock.
        self.baselines = OrderedDict()
        self.baselines_lock = Lock()

        # Serialises calibration so two threads can't both calibrate one key.
        self.calibration_lock = Lock()
        self.calibrating = {}

        # Bounded: the producer is pure CPU and the workers are network-bound, so
        # an unbounded queue would hold the whole wordlist (x insertion points)
        # in RAM before the first response lands.
        self.queue = queue.Queue(maxsize=max(1, self.options.args.threads * 10))

        # Requests actually sent, for progress logging.
        self.sent = 0
        self.sent_lock = Lock()
        self.failed = 0
        self.inconclusive = 0
        self.timing_phase = False

    # -- sending -------------------------------------------------------------

    def send(self, points, payloads, *, format_payload=True):
        """
        Build one request that fills every point in *points* with its payload and
        dispatch it. Returns ``(httpdiff_response, response_time_ms, error_bytes,
        insertions)``.

        HTTPInsert returns a single Response object (not a
        ``(resp, time, error)`` tuple): the raw requests.Response is ``.raw``,
        timing is ``.elapsed_ms`` (already ms), errors are ``.error``.
        """
        insertions = [
            ip.insert(payload, self.options.req, format=format_payload,
                      encode=not self.options.args.disable_encoding)
            for ip, payload in zip(points, payloads)
        ]
        time.sleep(self.options.args.sleep / 1000)
        if self.stop:
            return Response(None), 0.0, b"scan stopped", insertions

        result = self.options.req.send(
            insertions=insertions,
            allow_redirects=self.options.args.allow_redirects,
            timeout=self.options.args.timeout,
            verify=self.options.args.verify,
            proxies=self.options.proxies,
        )
        raw = result.raw
        response_time = result.elapsed_ms
        error = result.error
        if self.options.args.debug:
            self.options.logger.debug(
                f"Sent {[getattr(i, 'payload', '') for i in insertions]!r} -> "
                f"{[getattr(i, 'full_section', None) for i in insertions]}"
            )
        if error:
            self.options.logger.debug(f"Error occured while sending request: {error}")
            error = str(type(error)).encode()
        else:
            # httpdiff expects bytes here, never None (v4 returns None on success).
            error = b""

        with self.sent_lock:
            self.sent += 1
            sent = self.sent
        if sent % 1000 == 0:
            self.options.logger.info(f"Progress: {sent} requests sent, {self.reporter.count} finding(s)")

        return Response(raw), response_time, error, insertions

    # -- baseline cache ------------------------------------------------------

    def get_baseline(self, key):
        with self.baselines_lock:
            baseline = self.baselines.get(key)
            if baseline is not None:
                self.baselines.move_to_end(key)
            return baseline

    def store_baseline(self, key, baseline):
        with self.baselines_lock:
            self.baselines[key] = baseline
            self.baselines.move_to_end(key)
            self.evict_baselines()

    def evict_baselines(self):
        """Drop least-recently-used baselines past --max-baselines. Holds the lock."""
        limit = self.options.args.max_baselines
        if not limit:
            return
        for key in list(self.baselines):
            if len(self.baselines) <= limit:
                break
            if self.calibrating.get(key) is True:
                continue
            del self.baselines[key]
            self.calibrating.pop(key, None)
            self.options.logger.verbose(f"Evicted baseline for {self._label(key)}")

    # -- calibration ---------------------------------------------------------

    def add_calibration_response(self, baseline, resp, response_time, error, payloads):
        # One observation, with all reflected inputs normalized together.
        baseline.add_response(resp, response_time, error, payload=payloads)

    def calibrate_baseline(self, points, control=None, previous=None):
        """Extend a private bounded generation and freeze it before publication."""
        if self.stop:
            return None
        if control is not None and control[2] and not self.options.args.ignore_errors:
            self.stop = True
            self.options.logger.critical(f"Error occurred in recalibration control: {control[2]}")
            return None
        key = tuple(points)
        baseline = previous.fork() if previous is not None else Baseline()
        baseline.verbose = self.options.args.verbose
        baseline.analyze_all = not self.options.args.no_analyze_all
        self.options.logger.verbose(f"Calibrating baseline for {self._label(key)}")

        payloads = [_random_value() for _ in points]
        for i in range(self.options.args.num_calibrations):
            payloads = [_random_value() for _ in points]
            # send() already sleeps args.sleep; only wait the calibration surplus.
            sleep_time = max(0, self.options.args.calibration_sleep / 1000 - self.options.args.sleep / 1000)
            time.sleep(sleep_time)
            resp, response_time, error, insertions = self.send(points, payloads)
            if error and self.options.args.ignore_errors is False:
                self.stop = True
                self.options.logger.critical(f"Error occurred during calibration, stopping scan as ignore-errors is not set - {error}")
                return None
            self.add_calibration_response(baseline, resp, response_time, error,
                                          [v for ins in insertions for v in ins.reflection_payloads])

        sleep_time = self.options.args.calibration_sleep / 1000 or self.options.args.sleep / 1000
        time.sleep(sleep_time)
        resp, response_time, error, insertions = self.send(points, payloads)
        if error and self.options.args.ignore_errors is False:
            self.stop = True
            self.options.logger.critical(f"Error occurred during calibration, stopping scan as ignore-errors is not set - {error}")
            return None
        self.add_calibration_response(baseline, resp, response_time, error,
                                          [v for ins in insertions for v in ins.reflection_payloads])
        if control is not None:
            # Retain the random control that exposed drift, even if the fresh
            # burst did not reproduce it. Never train on candidate responses.
            self.add_calibration_response(baseline, *control[:3],
                                          [v for ins in control[3] for v in ins.reflection_payloads])
        self.options.logger.verbose(f"Done calibrating for {self._label(key)}")
        baseline.freeze()
        return baseline

    def ensure_baseline(self, points, key):
        """Return a calibrated baseline for *key*, calibrating it if it is missing."""
        baseline = self.get_baseline(key)
        if baseline is not None:
            return baseline
        self.calibration_lock.acquire()
        try:
            baseline = self.get_baseline(key)
            if baseline is None:
                baseline = self.calibrate_baseline(points)
                if baseline is not None:
                    self.store_baseline(key, baseline)
        finally:
            self.calibration_lock.release()
        return baseline

    def recalibrate(self, points, key, expected, control=None):
        # Recheck after acquiring the lock: a peer may already have published a
        # replacement. Never mutate a generation still used by another worker.
        with self.calibration_lock:
            current = self.get_baseline(key)
            if current is not None and current is not expected:
                return current
            baseline = self.calibrate_baseline(points, control, expected)
            if baseline is not None:
                self.store_baseline(key, baseline)
            return baseline

    def fail_job(self, message):
        with self.sent_lock:
            self.failed += 1
            count = self.failed
        if count <= 5 or count % 100 == 0:
            self.options.logger.error(f"Job failed ({count} total): {message}")

    def uncertain(self, message):
        with self.sent_lock:
            self.inconclusive += 1
            count = self.inconclusive
        if count <= 5 or count % 100 == 0:
            self.options.logger.warning(f"Inconclusive ({count} total): {message}")

    @staticmethod
    def content_diffs(baseline, response, elapsed, error, insertions=()):
        # Timing is evaluated independently, with no competing scan requests.
        return [d for d in baseline.find_diffs(response, elapsed, error,
                    payload=[v for ins in insertions for v in ins.reflection_payloads])
                if d["section"] != "response_time"]

    def check_timing(self, points, payloads1, *rest):
        import statistics
        dual = isinstance(self, DualFuzzer)
        if dual:
            payloads2, encoded = rest
            controls, candidates = payloads1, payloads2
        else:
            encoded, = rest
            controls, candidates = [ip.value for ip in points], payloads1
        threshold = self.options.args.timing_threshold
        trials = max(3, self.options.args.num_verifications + 1)
        control_times, differences = [], []
        observations = []
        for _ in range(trials):
            if self.stop:
                return
            time.sleep(self.options.args.timing_cooldown / 1000)
            before = self.send(points, controls, format_payload=dual)
            candidate = self.send(points, candidates)
            after = self.send(points, controls, format_payload=dual)
            if self.stop:
                return
            if any(result[2] for result in (before, candidate, after)):
                self.uncertain("transport error during isolated timing verification")
                return
            control_times.extend((before[1], after[1]))
            differences.append(candidate[1] - (before[1] + after[1]) / 2)
            observations.append({"before_ms": before[1], "candidate_ms": candidate[1], "after_ms": after[1]})
        if max(control_times) - min(control_times) > threshold / 2:
            self.uncertain("timing controls were unstable; no timing claim made")
            return
        direction = 1 if statistics.median(differences) >= 0 else -1
        if not all(delta * direction >= threshold for delta in differences):
            return
        first = before if dual else candidate
        result = build_result(
            self.options, self.scan_type, points, self.encode_payloads(first[3], encoded),
            first[0], first[1], first[2], changes={"response_time": [1, 1] if dual else 1},
            changed_sections=["response_time"], dual=dual,
            responses=[response_fields(before[0], before[1], before[2]),
                       response_fields(candidate[0], candidate[1], candidate[2])] if dual else None,
            extra={"verification": "isolated_timing", "timing_trials": observations,
                   "median_delta_ms": statistics.median(differences),
                   **({"payloads2": self.encode_payloads(candidate[3], encoded)} if dual else {})})
        self.reporter.report(result)

    # -- diff summaries ------------------------------------------------------

    @staticmethod
    def section_lengths(diffs):
        """{section: total number of diffs} for a single response's diffs."""
        out = {}
        for d in diffs:
            out[d["section"]] = out.get(d["section"], 0) + len(d["diffs"])
        return out

    @staticmethod
    def dual_section_lengths(diffs1, diffs2):
        """{section: [count in p1, count in p2]} across a dual comparison."""
        out = {}
        for d in diffs1:
            out.setdefault(d["section"], [0, 0])[0] += len(d["diffs"])
        for d in diffs2:
            out.setdefault(d["section"], [0, 0])[1] += len(d["diffs"])
        return out

    @staticmethod
    def encode_payloads(insertions, url_encoded):
        # url_encoded is either one bool for the whole finding (most scan types,
        # where a line's payloads share the URLENCODED: prefix) or a per-payload
        # sequence of bools (ClusterBomb, whose combos mix payloads from
        # different lines that may have been encoded independently).
        if isinstance(url_encoded, (list, tuple)):
            flags = list(url_encoded)
        else:
            flags = [url_encoded] * len(insertions)
        out = []
        for ins, flag in zip(insertions, flags):
            payload = ins.payload
            if flag:
                payload = f"URLENCODED:{quote(payload)}"
            out.append(payload)
        return out

    def _label(self, key):
        """Readable name for a baseline key (a tuple of insertion points)."""
        try:
            return "+".join(f"{ip.location}/{ip.key}" for ip in key)
        except Exception:
            return str(key)

    # -- job queue -----------------------------------------------------------

    def parse_line(self, line):
        """Strip the optional URLENCODED: prefix, returning (line, url_encoded)."""
        url_encoded = False
        if line.startswith("URLENCODED:"):
            line = line[len("URLENCODED:"):]
            line = unquote(line)
            url_encoded = True
        return line, url_encoded

    def iter_wordlist(self):
        """Yield the wordlist one line at a time (read lazily, not slurped)."""
        with open(self.options.args.wordlist, "r") as f:
            for line in f:
                for word in (line.splitlines() or [""]):
                    yield word

    def put_job(self, args):
        """Enqueue one job, blocking while the queue is full so the producer is
        paced to the workers. The timeout keeps a stopped scan from parking here."""
        while not self.stop:
            try:
                self.queue.put(args, timeout=0.5)
                return True
            except queue.Full:
                continue
        return False

    def drain_queue(self):
        """Discard pending jobs so the shutdown sentinels get through promptly."""
        while True:
            try:
                self.queue.get_nowait()
            except queue.Empty:
                return
            self.queue.task_done()

    def worker(self):
        while True:
            args = self.queue.get()
            try:
                if args is None:
                    return
                if not self.stop:
                    (self.check_timing if self.timing_phase else self.check)(*args)
            except Exception as exc:
                self.fail_job(repr(exc))
                self.options.logger.debug("Job traceback", exc_info=True)
            finally:
                self.queue.task_done()

    def _run_phase(self, insertion_points, threads):
        workers = [Thread(target=self.worker, daemon=True) for _ in range(threads)]
        for worker in workers:
            worker.start()
        try:
            self.produce_jobs(insertion_points)
        except KeyboardInterrupt:
            self.stop = True
        except Exception as exc:
            self.fail_job(repr(exc))
            self.stop = True
        finally:
            if self.stop:
                self.drain_queue()
            for _ in workers:
                while True:
                    try:
                        self.queue.put(None, timeout=0.1)
                        break
                    except queue.Full:
                        continue
                    except KeyboardInterrupt:
                        self.stop = True
            for worker in workers:
                while worker.is_alive():
                    try:
                        worker.join(0.1)
                    except KeyboardInterrupt:
                        self.stop = True

    def scan(self, insertion_points):
        self.insertion_points = insertion_points
        self._run_phase(insertion_points, self.options.args.threads)
        if self.options.args.timing and not self.stop:
            self.options.logger.info("Starting isolated timing phase (one worker, repeated bracketed controls)")
            self.timing_phase = True
            self._run_phase(insertion_points, 1)

    # -- to be provided by subclasses ---------------------------------------

    def produce_jobs(self, insertion_points):
        raise NotImplementedError

    def check(self, *args):
        raise NotImplementedError


class SingleFuzzer(BaseFuzzer):
    """Content comparisons share one immutable baseline for all confirmations."""
    scan_type = "Sniper"

    def check(self, points, payloads, url_encoded, checks=0):
        key = tuple(points)
        baseline = self.ensure_baseline(points, key)
        retries = 0
        evidence = None
        while baseline is not None and not self.stop:
            resp, elapsed, error, insertions = self.send(points, payloads)
            diffs = self.content_diffs(baseline, resp, elapsed, error, insertions)
            if not diffs:
                return
            control = self.send(points, [_random_value() for _ in points])
            if self.stop:
                return
            if self.content_diffs(baseline, *control):
                if retries >= self.options.args.max_recalibrations:
                    self.uncertain(f"baseline did not stabilize for {self._label(key)}")
                    return
                baseline = self.recalibrate(points, key, baseline, control)
                retries += 1
                checks = 0
                evidence = None
                continue
            if evidence is not None and evidence != diffs:
                self.uncertain("candidate differences changed between confirmations")
                return
            evidence = diffs
            if checks >= self.options.args.num_verifications:
                self.reporter.report(build_result(
                    self.options, self.scan_type, points, self.encode_payloads(insertions, url_encoded),
                    resp, elapsed, error, changes=self.section_lengths(diffs),
                    changed_sections=[d["section"] for d in diffs], dual=False))
                return
            checks += 1


class DualFuzzer(BaseFuzzer):
    """Compare paired payloads using a fixed generation and bounded retries."""
    scan_type = "DualSniper"

    def check(self, points, payloads1, payloads2, url_encoded, checks=0):
        key = tuple(points)
        baseline = self.ensure_baseline(points, key)
        retries = 0
        evidence = None
        while baseline is not None and not self.stop:
            first = self.send(points, payloads1)
            second = self.send(points, payloads2)
            diffs1 = self.content_diffs(baseline, *first)
            diffs2 = self.content_diffs(baseline, *second)
            if diffs1 == diffs2:
                return
            control = self.send(points, [_random_value() for _ in points])
            if self.stop:
                return
            if self.content_diffs(baseline, *control):
                if retries >= self.options.args.max_recalibrations:
                    self.uncertain(f"baseline did not stabilize for {self._label(key)}")
                    return
                baseline = self.recalibrate(points, key, baseline, control)
                retries += 1
                checks = 0
                evidence = None
                continue
            if evidence is not None and evidence != (diffs1, diffs2):
                self.uncertain("paired differences changed between confirmations")
                return
            evidence = (diffs1, diffs2)
            if checks >= self.options.args.num_verifications:
                self.reporter.report(build_result(
                    self.options, self.scan_type, points, self.encode_payloads(first[3], url_encoded),
                    *first[:3], changes=self.dual_section_lengths(diffs1, diffs2),
                    changed_sections=[d["section"] for d in diffs1 + diffs2], dual=True,
                    responses=[response_fields(*first[:3]), response_fields(*second[:3])],
                    extra={"payloads2": self.encode_payloads(second[3], url_encoded)}))
                return
            checks += 1
