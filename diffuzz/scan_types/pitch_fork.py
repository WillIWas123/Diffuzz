from diffuzz.scan_types.base import SingleFuzzer


class PitchFork(SingleFuzzer):
    """Every insertion point at once, one payload each (split on §§§§)."""

    scan_type = "PitchFork"

    def produce_jobs(self, insertion_points):
        points = tuple(insertion_points)
        for line in self.iter_wordlist():
            if self.stop:
                return
            word, url_encoded = self.parse_line(line)
            payloads = word.split("§§§§")
            if len(points) != len(payloads):
                self.fail_job(
                    f"len(insertion points) != len(payloads) ({len(points)} != {len(payloads)})")
                return
            if not self.put_job((points, payloads, url_encoded)):
                return
