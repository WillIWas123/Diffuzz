from itertools import product

from diffuzz.scan_types.base import SingleFuzzer


class ClusterBomb(SingleFuzzer):
    """
    Cartesian product of per-insertion-point payload lists.

    Unlike PitchFork (which pairs the i-th payload of each column line-by-line),
    ClusterBomb treats each column of the wordlist as an independent payload list
    for that insertion point and fuzzes *every* combination across the points.

    The wordlist format is the same one payload-per-point line PitchFork uses --
    ``payload_ip1§§§§payload_ip2§§§§...`` -- but the columns are collected into
    per-point lists and then combined:

        a§§§§1        col 0 = [a, b]        product = (a,1) (a,2) (b,1) (b,2)
        b§§§§2        col 1 = [1, 2]

    Building the columns reads the wordlist once into memory (bounded by the
    wordlist, not by the product); the product itself is generated lazily and
    paced by the bounded job queue, so a huge combination space never piles up.
    """

    scan_type = "ClusterBomb"

    def produce_jobs(self, insertion_points):
        points = tuple(insertion_points)
        n = len(points)

        # Collect each column into its own payload list, de-duplicated (a repeated
        # payload in one position would only multiply out into redundant combos).
        # Each entry keeps whether its line carried the URLENCODED: prefix, since
        # a combo can mix payloads that were encoded independently.
        columns = [[] for _ in range(n)]
        seen = [set() for _ in range(n)]
        for line in self.iter_wordlist():
            if self.stop:
                return
            word, url_encoded = self.parse_line(line)
            payloads = word.split("§§§§")
            if len(payloads) != n:
                self.fail_job(
                    f"len(insertion points) != len(payloads) ({n} != {len(payloads)})")
                return
            for j, payload in enumerate(payloads):
                if payload not in seen[j]:
                    seen[j].add(payload)
                    columns[j].append((payload, url_encoded))

        if any(not col for col in columns):
            self.fail_job(
                "ClusterBomb needs at least one payload for every insertion point")
            return

        for combo in product(*columns):
            if self.stop:
                return
            payloads = [payload for payload, _ in combo]
            flags = [flag for _, flag in combo]
            if not self.put_job((points, payloads, flags)):
                return
