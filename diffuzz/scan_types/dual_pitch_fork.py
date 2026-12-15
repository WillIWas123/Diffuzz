from diffuzz.scan_types.base import DualFuzzer


class DualPitchFork(DualFuzzer):
    """
    Two payload sets compared against each other, one payload per point per set.

    Each line holds set 1 followed by set 2, separated by §§§§:
        set1_ip1 §§§§ set1_ip2 §§§§ ... §§§§ set2_ip1 §§§§ set2_ip2 §§§§ ...
    For 2 points: set1_ip1§§§§set1_ip2§§§§set2_ip1§§§§set2_ip2
    """

    scan_type = "DualPitchFork"

    def produce_jobs(self, insertion_points):
        points = tuple(insertion_points)
        n = len(points)
        for line in self.iter_wordlist():
            if self.stop:
                return
            word, url_encoded = self.parse_line(line)
            payloads = word.split("§§§§")
            if len(payloads) != 2 * n:
                self.fail_job(
                    f"DualPitchFork expects 2 payloads per insertion point "
                    f"(set 1 then set 2): need {2 * n}, got {len(payloads)}")
                return
            if not self.put_job((points, payloads[:n], payloads[n:], url_encoded)):
                return
