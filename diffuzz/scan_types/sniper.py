from diffuzz.scan_types.base import SingleFuzzer


class Sniper(SingleFuzzer):
    """One insertion point at a time, one payload per wordlist line."""

    scan_type = "Sniper"

    def produce_jobs(self, insertion_points):
        for ip in insertion_points:
            if self.stop:
                return
            for line in self.iter_wordlist():
                if self.stop:
                    return
                payload, url_encoded = self.parse_line(line)
                if not self.put_job(((ip,), [payload], url_encoded)):
                    return
