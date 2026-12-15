"""
Output handling for Diffuzz.

Findings go to stdout (or --output file); all logs go to stderr. This keeps the
result stream clean for piping/parsing regardless of how noisy calibration gets.

Three formats (--output-format / -of):
  * pretty   - human readable, aligned, colorized on a TTY (default)
  * json     - one JSON object per line (JSONL), full detail
  * payloads - minimal: just the payload(s) that triggered each diff, one finding
               per line (tab-separated when an attack uses multiple insertion points)

A single Reporter instance is created on Options and shared by every scan type.
build_result() assembles the per-finding dict so each scan type stays thin.
"""

import json
import sys
import threading
import time


_RESET = "\033[0m"
_BOLD = "\033[1m"
_COLORS = {
    "green": "\033[32m", "cyan": "\033[36m", "yellow": "\033[33m",
    "red": "\033[31m", "blue": "\033[34m", "magenta": "\033[35m", "grey": "\033[90m",
}

# The Manual location's FUZZ marker. Stripped from a reported target URL so a
# finding never points at a literal "FUZZ" that was only ever a placeholder.
_MARKER = "FUZZ"


def _status_color(status_code):
    try:
        return {2: "green", 3: "cyan", 4: "yellow", 5: "red"}[int(status_code) // 100]
    except (TypeError, ValueError, KeyError):
        return "grey"


def parse_headers(raw):
    """Header blob (bytes) from httpdiff -> ordered dict."""
    headers = {}
    if not raw:
        return headers
    if isinstance(raw, bytes):
        raw = raw.decode("latin-1", errors="replace")
    for line in raw.splitlines():
        if ":" in line:
            key, _, value = line.partition(":")
            headers[key.strip()] = value.strip()
    return headers


def point_label(insertion_point):
    """Compact, human-friendly identifier for an insertion point, e.g. 'query/id'."""
    try:
        label = f"{insertion_point.location}/{insertion_point.key}"
        if getattr(insertion_point, "index", 0):
            label += f"[{insertion_point.index}]"
        return label
    except Exception:
        return str(insertion_point)


def _clean_url(options):
    """Best-effort target URL, with any leftover FUZZ markers stripped."""
    try:
        url = str(options.req.url)
        return url.replace(_MARKER, "") if _MARKER in url else url
    except Exception:
        return None


def response_fields(resp, response_time, error):
    """Extract the response-level detail shared by every finding."""
    fields = {
        "status_code": None,
        "reason": None,
        "content_length": None,
        "response_time_ms": round(response_time, 1) if response_time is not None else None,
        "location": None,
        "redirected": False,
        "redirect_status": None,
        "error": None,
    }
    if error:
        fields["error"] = error.decode("latin-1", errors="replace") if isinstance(error, bytes) else str(error)
    if resp is not None and not getattr(resp, "none", False):
        fields["status_code"] = resp.status_code
        reason = resp.reason
        fields["reason"] = reason.decode("latin-1", errors="replace") if isinstance(reason, bytes) else reason
        fields["content_length"] = len(resp.content)
        for k, v in parse_headers(resp.headers).items():
            if k.lower() == "location":
                fields["location"] = v
                break
        if getattr(resp, "history", None):
            fields["redirected"] = True
            try:
                fields["redirect_status"] = resp.history[0].status_code
            except Exception:
                pass
    return fields


def build_result(options, scan_type, insertion_points, payloads, resp, response_time,
                 error, changes, changed_sections, dual=False, responses=None, extra=None):
    """Assemble a JSON-serializable finding record used by all scan types."""
    labels = [point_label(ip) for ip in insertion_points]
    result = {
        "scan_type": scan_type,
        "insertion_point": labels[0] if len(labels) == 1 else labels,
        "payloads": list(payloads),
        "url": _clean_url(options),
        "dual": dual,
    }
    result.update(response_fields(resp, response_time, error))
    result["changed_sections"] = list(dict.fromkeys(changed_sections))
    result["changes"] = changes
    if dual and responses is not None:
        result["responses"] = responses
    if extra:
        result.update(extra)
    return result


class Reporter:
    """Thread-safe sink for findings. One instance per scan, shared by scan types."""

    def __init__(self, fmt="pretty", color=True, output=None, logger=None):
        self.fmt = fmt
        self.logger = logger
        self._lock = threading.Lock()
        self._count = 0
        self._start = time.time()

        if output and output not in ("-", "/dev/stdout"):
            self._fh = open(output, "w", buffering=1)
            self._owns_fh = True
            self._is_tty = False
        else:
            self._fh = sys.stdout
            self._owns_fh = False
            self._is_tty = sys.stdout.isatty()
        self.color = color and self._is_tty

    @property
    def count(self):
        return self._count

    def _c(self, text, color=None, bold=False):
        if not self.color:
            return text
        prefix = (_BOLD if bold else "") + (_COLORS.get(color, "") if color else "")
        return f"{prefix}{text}{_RESET}" if prefix else text

    def _write(self, line):
        with self._lock:
            self._fh.write(line + "\n")
            if not self._owns_fh:
                self._fh.flush()

    def report(self, result):
        with self._lock:
            self._count += 1
        if self.fmt == "json":
            self._write(json.dumps(result, sort_keys=False))
        elif self.fmt == "payloads":
            payloads = list(result.get("payloads", []))
            if result.get("dual") and result.get("payloads2"):
                payloads = payloads + list(result["payloads2"])
            self._write("\t".join(payloads))
        else:
            self._write(self._format_pretty(result))

    def _format_pretty(self, r):
        sc = r.get("status_code")
        status = self._c(f"{(str(sc) if sc is not None else 'ERR'):>3}", _status_color(sc), bold=True)

        ip = r.get("insertion_point")
        ip_str = ",".join(ip) if isinstance(ip, list) else str(ip)
        ip_str = self._c(f"[{ip_str}]", "blue")

        payloads = r.get("payloads", [])
        pay_str = self._c("  ".join(repr(p) for p in payloads), bold=True)
        if r.get("dual") and r.get("payloads2"):
            p2 = self._c("  ".join(repr(p) for p in r["payloads2"]), bold=True)
            pay_str = f"{pay_str} {self._c('vs', 'grey')} {p2}"

        extras = []
        if r.get("content_length") is not None:
            extras.append(self._c(f"{r['content_length']}B", "grey"))
        if r.get("response_time_ms") is not None:
            extras.append(self._c(f"{r['response_time_ms']:.0f}ms", "magenta"))
        if r.get("location"):
            extras.append(self._c(f"-> {r['location']}", "cyan"))
        if r.get("error"):
            extras.append(self._c(f"error={r['error']}", "red"))
        extra_str = "  ".join(extras)

        # changes can be {section: int} (single) or {section: [int, int]} (dual)
        changes = r.get("changes", {})
        parts = []
        for section, val in changes.items():
            if isinstance(val, (list, tuple)):
                parts.append(f"{section}={val[0]}/{val[1]}")
            else:
                parts.append(f"{section}={val}")
        change_str = self._c(" ".join(parts), "grey")

        head = f"  [{status}] {ip_str} {pay_str}"
        if extra_str:
            head += f"  {extra_str}"
        if change_str:
            label = "changed (p1/p2):" if r.get("dual") else "changed:"
            head += f"\n        {self._c(label, 'grey')} {change_str}"
        return head

    def summary(self, failed=0, inconclusive=0, stopped=False):
        elapsed = time.time() - self._start
        msg = f"Scan {'incomplete' if failed or inconclusive or stopped else 'complete'}: {self._count} finding(s), {failed} failed, {inconclusive} inconclusive in {elapsed:.1f}s"
        if self.logger:
            (self.logger.error if failed or inconclusive or stopped else self.logger.info)(msg)
        else:
            sys.stderr.write(msg + "\n")

    def close(self):
        if self._owns_fh:
            self._fh.close()
