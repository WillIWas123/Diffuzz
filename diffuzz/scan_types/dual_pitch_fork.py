from httpdiff import Baseline, Response
from diffuzz.output import build_result, response_fields
from httpinsert.location import Location

import queue
from threading import Thread, Lock
import random
import time
import string

import sys

from urllib.parse import urlunparse, quote,urlparse,unquote

class DualPitchFork: 
    def __init__(self, options):
        self.stop=False
        self.options=options
        self.baseline = None
        self.calibration_lock = Lock()
        self.calibrating = False
        self.queue = queue.Queue()


    def calibrate_baseline(self,insertion_points):
        baseline = self.baseline or  Baseline()
        baseline.verbose = self.options.args.verbose
        baseline.analyze_all = not self.options.args.no_analyze_all
        self.options.logger.verbose("Calibrating baseline")

        sleep_time = self.options.args.calibration_sleep/1000 or self.options.args.sleep/1000
        payloads = [''.join(random.choices(string.ascii_uppercase + string.digits, k=random.randint(3,50))) for _ in range(len(insertion_points))] # Generating in case num_calibrations is 0
        for i in range(self.options.args.num_calibrations):
            payloads = [''.join(random.choices(string.ascii_uppercase + string.digits, k=random.randint(3,50))) for _ in range(len(insertion_points))]
            time.sleep(sleep_time)
            resp,response_time,error,_= self.send(insertion_points,payloads)
            if error and self.options.args.ignore_errors is False:
                self.stop=True
                self.options.logger.critical(f"Error occurred during calibration, stopping scan as ignore-errors is not set - {error}")
                return None
            for j in payloads:
                baseline.add_response(resp,response_time,error,j)

        time.sleep(sleep_time)
        resp, response_time, error,_= self.send(insertion_points,payloads)
        if error and self.options.args.ignore_errors is False:
            self.stop=True
            self.options.logger.critical(f"Error occurred during calibration, stopping scan as ignore-errors is not set - {error}")
        for j in payloads:
            baseline.add_response(resp,response_time,error,j)
        self.options.logger.verbose("Done calibrating")
        return baseline



    def send(self,insertion_points,payloads):
        time.sleep(self.options.args.sleep/1000)
        insertions = []
        for payload, insertion_point in zip(payloads, insertion_points):
            insertion = insertion_point.insert(payload,self.options.req,format_payload=True,default_encoding = not self.options.args.disable_encoding)
            insertions.append(insertion)
        if self.stop is True:
            return None, 0.0, b"self.stop is True, terminating execution", []
        resp,response_time,error = self.options.req.send(debug=self.options.args.debug,insertions=insertions,allow_redirects=self.options.args.allow_redirects,timeout=self.options.args.timeout,verify=self.options.args.verify,proxies=self.options.proxies)
        if error:
            self.options.logger.debug(f"Error occured while sending request: {error}")
            error = str(type(error)).encode()
        resp=Response(resp)
        insertion_payloads = []
        for insertion in insertions:
            insertion_payloads.append(insertion.payload)
        return resp,response_time,error,insertion_payloads



    def check_payload(self,payloads,insertion_points,url_encoded,checks=0):
        payloads3 = [''.join(random.choices(string.ascii_uppercase + string.digits, k=random.randint(3,50))) for _ in range(len(insertion_points))]

        if self.baseline is None:
            self.calibration_lock.acquire()
            if self.baseline is None:
                self.baseline =  self.calibrate_baseline(insertion_points)
            self.calibration_lock.release()
        baseline = self.baseline
        if self.stop is True:
            return

        # payloads holds set 1 followed by set 2, each with one payload per
        # insertion point: [set1_ip1, set1_ip2, ..., set2_ip1, set2_ip2, ...].
        # Split down the middle: the first half is set 1, the second half set 2.
        half = len(payloads) // 2
        payloads1 = payloads[:half]
        payloads2 = payloads[half:]
        resp,response_time,error,insertion_payloads = self.send(insertion_points,payloads1)

        diffs = list(baseline.find_diffs(resp,response_time,error))


        resp2,response_time2,error2,insertion_payloads2 = self.send(insertion_points,payloads2)

        diffs2 = list(baseline.find_diffs(resp2,response_time2,error2))

        if diffs == diffs2:
            return

        resp3,response_time3,error3,_= self.send(insertion_points,payloads3)

        if self.stop is True:
            return

        diffs3 = list(self.baseline.find_diffs(resp3,response_time3,error3))

        sections_diffs3_len = {}
        for i in diffs3:
            if i["section"] not in sections_diffs3_len.keys():
                sections_diffs3_len[i["section"]] = 0
            sections_diffs3_len[i["section"]] += len(i["diffs"])

        for _ in diffs3:
            if self.calibrating is True:
                self.calibration_lock.acquire() # Wait for calibration to finish
                self.calibration_lock.release()
                return self.check_payload(payloads,insertion_points,url_encoded,checks=checks)
            self.calibration_lock.acquire()
            self.calibrating = True
            self.options.logger.verbose(f"Baseline changed, calibrating again - {sections_diffs3_len}")
            self.baseline = self.calibrate_baseline(insertion_points)
            self.calibration_lock.release()
            self.calibrating = False
            return self.check_payload(payloads,insertion_points,url_encoded,checks=checks)

            
        if checks >= self.options.args.num_verifications:
            sections_diffs_len = {}
            for i in diffs:
                if i["section"] not in sections_diffs_len.keys():
                    sections_diffs_len[i["section"]] = [0,0]
                sections_diffs_len[i["section"]][0] += len(i["diffs"])
            for i in diffs2:
                if i["section"] not in sections_diffs_len.keys():
                    sections_diffs_len[i["section"]] = [0,0]
                sections_diffs_len[i["section"]][1] += len(i["diffs"])

            def _enc(seq):
                out = []
                for i in seq:
                    if url_encoded is True:
                        i = "URLENCODED:"+quote(i)
                    out.append(i)
                return out
            payloads1_list = _enc(insertion_payloads)
            payloads2_list = _enc(insertion_payloads2)

            self.options.logger.debug(f"Diffs:\n{str(diffs)}\nDiffs2:\n{str(diffs2)}\n")
            result = build_result(
                self.options, "DualPitchFork", insertion_points, payloads1_list,
                resp, response_time, error,
                changes=sections_diffs_len, changed_sections=list(sections_diffs_len.keys()),
                dual=True,
                responses=[response_fields(resp, response_time, error),
                           response_fields(resp2, response_time2, error2)],
                extra={"payloads2": payloads2_list},
            )
            self.options.reporter.report(result)

        else:
            return self.check_payload(payloads,insertion_points,url_encoded,checks=checks+1)

    def worker(self):
        while True:
            args = self.queue.get()
            if args is None:
                break
            try:
                self.check_payload(*args)
            except Exception:
                pass
            finally:
                self.queue.task_done()


    def scan(self, insertion_points):
        jobs = []

        for _ in range(self.options.args.threads):
            job = Thread(target=self.worker, daemon=True)
            job.start()
            jobs.append(job)

        with open(self.options.args.wordlist, "r") as f:
            wordlist = f.read().splitlines()

        for word in wordlist:
            url_encoded=False
            if word.startswith("URLENCODED:"):
                word = word.split("URLENCODED:")[1]
                word = unquote(word) # URL decoding
                url_encoded=True
            # Each line holds two payload sets separated by §§§§, set 1 first then
            # set 2, with one payload per insertion point in each set:
            #   set1_ip1 §§§§ set1_ip2 §§§§ ... §§§§ set2_ip1 §§§§ set2_ip2 §§§§ ...
            # For 2 insertion points that is: set1_ip1§§§§set1_ip2§§§§set2_ip1§§§§set2_ip2
            payloads = word.split("§§§§")
            if len(insertion_points)*2 != len(payloads):
                self.options.logger.critical(
                    f"DualPitchFork expects 2 payloads per insertion point "
                    f"(set 1 then set 2): need {len(insertion_points)*2}, got {len(payloads)}"
                )
                break

            if self.stop is True:
                break
            self.queue.put((payloads,insertion_points,url_encoded))

        for _ in range(self.options.args.threads):
            self.queue.put(None)

        for job in jobs:
            job.join()
