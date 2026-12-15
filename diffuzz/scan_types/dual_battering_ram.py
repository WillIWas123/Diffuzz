from diffuzz.scan_types.base import DualFuzzer


class DualBatteringRam(DualFuzzer):
    """Every point at once, comparing payload1 to payload2 (line: p1§§§§p2)."""

    scan_type = "DualBatteringRam"

    def produce_jobs(self, insertion_points):
        points = tuple(insertion_points)
        for line in self.iter_wordlist():
            if self.stop:
                return
            word, url_encoded = self.parse_line(line)
            parts = word.split("§§§§")
            if len(parts) != 2:
                self.fail_job(
                    f"DualBatteringRam expects 2 payloads per line (p1§§§§p2), got {len(parts)}")
                return
            p1, p2 = parts
            if not self.put_job((points, [p1] * len(points), [p2] * len(points), url_encoded)):
                return
