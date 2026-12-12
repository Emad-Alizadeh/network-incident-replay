"""Offline regression tests. Run with: python -m unittest -v"""
from pathlib import Path
import json
import struct
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

from analyze import analyze, dns_question
from capture import CaptureError, stream
from make_fixtures import classic, pcapng, records, block, tcp_frame
from replay import run

ROOT=Path(__file__).parent
BASE=ROOT/"fixtures/baseline.pcap"
INC=ROOT/"fixtures/incident.pcapng"


class TestReplay(unittest.TestCase):
    def write(self, data):
        directory=tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path=Path(directory.name)/"data.capture"
        path.write_bytes(data)
        return path

    def test_fixture_capture_validity_and_reproducibility(self):
        self.assertEqual(BASE.read_bytes(),b"".join(classic(records(False))))
        self.assertEqual(INC.read_bytes(),b"".join(pcapng(records(True))))
        self.assertEqual(len(list(stream(BASE))),9)
        self.assertEqual(len(list(stream(INC))),10)

    def test_expected_baseline_and_incident_signals(self):
        baseline=analyze(BASE)
        incident=analyze(INC)
        self.assertEqual(baseline["dns_median_ms"],24)
        self.assertNotIn("possible_tcp_retransmissions",baseline["counts"])
        self.assertEqual(incident["dns_median_ms"],230)
        self.assertEqual(incident["counts"]["slow_dns_responses"],1)
        self.assertEqual(incident["counts"]["possible_tcp_retransmissions"],1)
        self.assertEqual(incident["timeline"][1]["start_ms"],530)

    def test_custom_threshold(self):
        self.assertNotIn("slow_dns_responses",analyze(INC,250)["counts"])
        self.assertEqual(analyze(BASE,24)["counts"]["slow_dns_responses"],1)

    def test_repeated_tcp_segment_within_two_ms_is_not_counted_as_retransmission(self):
        segment=tcp_frame(1,True,1001,3001,0x18,b"demo")
        p=self.write(b"".join(classic([(0,segment),(1,segment),(200,segment)])))
        c=analyze(p)["counts"]
        self.assertEqual(c["near_duplicate_tcp_segments"],1)
        self.assertEqual(c["possible_tcp_retransmissions"],1)

    def test_new_tcp_connection_does_not_inherit_the_old_sequence_range(self):
        segment=tcp_frame(1,True,1001,3001,0x18,b"demo")
        restart=tcp_frame(2,True,1000,0,0x02)
        p=self.write(b"".join(classic([(0,segment),(100,restart),(200,segment)])))
        self.assertNotIn("possible_tcp_retransmissions",analyze(p)["counts"])

    def test_big_endian_pcap_with_nanosecond_timestamp(self):
        frame=tcp_frame(1,True,1000,0,0x02)
        content=(struct.pack(">IHHiiII",0xa1b23c4d,2,4,0,0,65535,1)
                 +struct.pack(">IIII",1,123,len(frame),len(frame))+frame)
        pkt=next(stream(self.write(content)))
        self.assertEqual(pkt.ns,10**9+123)

    def test_pcapng_binary_timestamp_resolution(self):
        frame=tcp_frame(1,True,1000,0,0x02)
        b=(block(0x0A0D0D0A,struct.pack("<IHHq",0x1a2b3c4d,1,0,-1))
           +block(1,struct.pack("<HHI",1,0,65535)+struct.pack("<HHB3xHH",9,1,0x8A,0,0))
           +block(6,struct.pack("<IIIII",0,0,512,len(frame),len(frame))+frame))
        self.assertEqual(next(stream(self.write(b))).ns,500_000_000)

    def test_truncated_and_broken_records_are_rejected(self):
        with self.assertRaises(CaptureError):
            list(stream(self.write(BASE.read_bytes()[:-1])))
        bad=bytearray(INC.read_bytes())
        bad[-1]^=1
        with self.assertRaises(CaptureError):
            list(stream(self.write(bytes(bad))))
        with self.assertRaises(CaptureError):
            list(stream(self.write(b"not a capture")))

    def test_dns_compression_cycle_is_rejected(self):
        header=struct.pack("!6H",1,0x0100,1,0,0,0)
        self.assertIsNone(dns_question(header+b"\xc0\x0c\x00\x01\x00\x01"))

    def test_report_does_not_export_fixture_identifiers(self):
        with tempfile.TemporaryDirectory() as d:
            out=Path(d)
            run(BASE,INC,out,100)
            for name in ("summary.json","report.html","timeline.svg"):
                s=(out/name).read_text(encoding="utf-8")
                for private in ("192.0.2.10","198.51.100.20","lab.example","49152","baseline.pcap","incident.pcapng"):
                    self.assertNotIn(private,s)
            json.loads((out/"summary.json").read_text())
            ET.parse(out/"timeline.svg")

    def test_cli_writes_complete_report_and_clean_errors(self):
        with tempfile.TemporaryDirectory() as d:
            out=Path(d)/"with spaces"
            cmd=[sys.executable,str(ROOT/"replay.py"),str(BASE),str(INC),"--out",str(out)]
            res=subprocess.run(cmd,capture_output=True,text=True,check=True)
            self.assertIn("230.0 ms",res.stdout)
            self.assertEqual({p.name for p in out.iterdir()},{"report.html","summary.json","timeline.svg"})
            bad=subprocess.run(cmd+["--slow-dns-ms","nan"],capture_output=True,text=True)
            self.assertEqual(bad.returncode,2)
            self.assertIn("positive finite",bad.stderr)
            self.assertNotIn("Traceback",bad.stderr)


if __name__=="__main__":
    unittest.main()
