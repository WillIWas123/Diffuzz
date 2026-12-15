from diffuzz.scan_types.base import SingleFuzzer


class BatteringRam(SingleFuzzer):
    """Every insertion point at once, all with the same payload."""

    scan_type = "BatteringRam"

    def produce_jobs(self, insertion_points):
        points = tuple(insertion_points)
        for line in self.iter_wordlist():
            if self.stop:
                return
            payload, url_encoded = self.parse_line(line)
            if not self.put_job((points, [payload] * len(points), url_encoded)):
                return
