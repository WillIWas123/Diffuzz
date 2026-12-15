from itertools import product

from diffuzz.scan_types.base import DualFuzzer


class DualClusterBomb(DualFuzzer):
    """
    Dual ClusterBomb: cartesian product of per-point (p1, p2) payload pairs.

    Each insertion point gets its own list of comparison pairs; every combination
    across the points is fuzzed, and for each combination the set-1 payloads
    (all the p1s) are compared against the set-2 payloads (all the p2s).

    Each line holds a ``(p1, p2)`` pair per insertion point, flattened and
    separated by §§§§:  ``p1§§§§p2§§§§p1§§§§p2 ...`` (2 values per point):

        u1§§§§x1§§§§v1§§§§y1     point 0 pairs = [(u1,x1),(u2,x2)]
        u2§§§§x2§§§§v2§§§§y2     point 1 pairs = [(v1,y1),(v2,y2)]

    The columns are read once into memory (bounded by the wordlist); the product
    is generated lazily and paced by the bounded job queue.
    """

    scan_type = "DualClusterBomb"

    def produce_jobs(self, insertion_points):
        points = tuple(insertion_points)
        n = len(points)

        # One list of (p1, p2, url_encoded) pairs per insertion point, de-duped so
        # a repeated pair in a position does not multiply out into redundant combos.
        columns = [[] for _ in range(n)]
        seen = [set() for _ in range(n)]
        for line in self.iter_wordlist():
            if self.stop:
                return
            word, url_encoded = self.parse_line(line)
            payloads = word.split("§§§§")
            if len(payloads) != 2 * n:
                self.fail_job(
                    f"len(insertion points) * 2 != len(payloads) ({2 * n} != {len(payloads)})")
                return
            for j in range(n):
                p1, p2 = payloads[2 * j], payloads[2 * j + 1]
                if (p1, p2) not in seen[j]:
                    seen[j].add((p1, p2))
                    columns[j].append((p1, p2, url_encoded))

        if any(not col for col in columns):
            self.fail_job(
                "DualClusterBomb needs at least one payload pair for every insertion point")
            return

        for combo in product(*columns):
            if self.stop:
                return
            payloads1 = [p1 for p1, _, _ in combo]
            payloads2 = [p2 for _, p2, _ in combo]
            flags = [flag for _, _, flag in combo]
            if not self.put_job((points, payloads1, payloads2, flags)):
                return
