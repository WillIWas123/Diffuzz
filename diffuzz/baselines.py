"""Scanner adapter for HTTPDiff 4 frozen calibration generations."""
from httpdiff import Baseline as HTTPDiffBaseline


class Baseline(HTTPDiffBaseline):
    def find_diffs(self, response, response_time=0, error=b"", payload=None):
        return list(super().find_diffs(response, response_time, error, payload=payload))
