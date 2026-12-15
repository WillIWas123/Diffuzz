from diffuzz.scan_types.base import DualFuzzer


class DualSniper(DualFuzzer):
    """One insertion point at a time, comparing payload1 to payload2 (line: p1§§§§p2)."""

    scan_type = "DualSniper"

    def produce_jobs(self, insertion_points):
        for ip in insertion_points:
            if self.stop:
                return
            for line in self.iter_wordlist():
                if self.stop:
                    return
                word, url_encoded = self.parse_line(line)
                parts = word.split("§§§§")
                if len(parts) != 2:
                    self.fail_job(
                        f"DualSniper expects 2 payloads per line (p1§§§§p2), got {len(parts)}")
                    return
                p1, p2 = parts
                if not self.put_job(((ip,), [p1], [p2], url_encoded)):
                    return
