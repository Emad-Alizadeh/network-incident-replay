"""Read-only signals: UDP DNS timing and repeated TCP payload sequence ranges."""
from collections import Counter
import math
import statistics
import struct

from capture import stream

ETHERNET = 1
RAW_IP_LINKS = (101, 228)
MAX_TRACKED = 50_000
MAX_EVENTS = 4_000
REPEAT_WINDOW_NS = 5_000_000_000
NEAR_DUP_NS = 2_000_000


def ipv4(frame):
    data = frame.data
    if frame.link == ETHERNET:
        if len(data) < 14:
            return None, "malformed"
        ethertype = int.from_bytes(data[12:14], "big")
        pos = 14
        for _ in range(2):
            if ethertype not in (0x8100, 0x88A8):
                break
            if len(data) < pos + 4:
                return None, "malformed"
            ethertype = int.from_bytes(data[pos+2:pos+4], "big")
            pos += 4
        if ethertype != 0x0800:
            return None, "non_ipv4"
        data = data[pos:]
    elif frame.link not in RAW_IP_LINKS:
        return None, "unsupported_link"
    if not data or data[0] >> 4 != 4:
        return None, "non_ipv4"
    if len(data) < 20:
        return None, "malformed"
    ihl = (data[0] & 15) * 4
    length, frag = struct.unpack_from("!H2xH", data, 2)
    if ihl < 20 or length < ihl or length > len(data):
        return None, "malformed"
    if frag & 0x3FFF:
        return None, "fragmented"
    return (data[12:16], data[16:20], data[9], data[ihl:length]), None


def dns_question(payload):
    if len(payload) < 12:
        return None
    ident, flags, questions = struct.unpack_from("!HHH", payload)
    if questions != 1 or flags & 0x7800:  # single standard DNS query/response
        return None
    cursor = 12
    after = None
    labels = []
    seen = set()
    expanded = 0
    while cursor < len(payload) and cursor not in seen and len(seen) < 128:
        seen.add(cursor)
        n = payload[cursor]
        cursor += 1
        if n == 0:
            after = after or cursor
            break
        if n & 0xC0 == 0xC0:
            if cursor >= len(payload):
                return None
            after = after or cursor+1
            cursor = ((n & 63) << 8) | payload[cursor]
            continue
        if n > 63 or cursor+n > len(payload):
            return None
        expanded += n+1
        if expanded > 254:
            return None
        labels.append(payload[cursor:cursor+n].lower())
        cursor += n
    else:
        return None
    if after + 4 > len(payload):
        return None
    qtype, qclass = struct.unpack_from("!HH", payload, after)
    return ident, (tuple(labels), qtype, qclass), bool(flags & 0x8000)


def percentile(values, fraction):
    if not values:
        return None
    ordered = sorted(values)
    return ordered[max(0, math.ceil(len(values)*fraction)-1)]


def analyze(path, slow_ms=100.0):
    base = None
    last = None
    counts = Counter()
    dns = {}
    tcp = {}
    latencies = []
    events = []
    tcp_flows = set()

    def add(kind, start, end=None, value=None):
        # Never include IP addresses, names, ports, payloads, or file names.
        if len(events) == MAX_EVENTS:
            counts["omitted_timeline_events"] += 1
            return
        events.append({"kind":kind, "start_ms":round((start-base)/1e6, 3),
                       "end_ms":None if end is None else round((end-base)/1e6, 3),
                       "value_ms":None if value is None else round(value,3)})

    def bounded_put(mapping, key, value):
        if key not in mapping and len(mapping) == MAX_TRACKED:
            mapping.pop(next(iter(mapping)))
            counts["tracking_evictions"] += 1
        mapping[key] = value

    for frame in stream(path):
        counts["packets"] += 1
        if counts["packets"] > 400_000:
            from capture import CaptureError
            raise CaptureError("Capture exceeds the 400,000-packet analysis limit.")
        ns = frame.ns
        if base is None:
            base = ns
        if last is not None and ns < last:
            counts["out_of_order_timestamps"] += 1
            continue
        last = ns
        packet, error = ipv4(frame)
        if error:
            counts[error] += 1
            continue
        src, dst, proto, body = packet
        if proto == 17 and len(body) >= 8:
            sport, dport, udp_len = struct.unpack_from("!HHH", body)
            if udp_len < 8 or udp_len > len(body) or 53 not in (sport,dport):
                continue
            q = dns_question(body[8:udp_len])
            if not q:
                counts["unparsed_dns"] += 1
                continue
            ident, question, reply = q
            if not reply and dport == 53:
                counts["dns_queries"] += 1
                key = (src,sport,dst,dport,ident,question)
                if key not in dns:
                    bounded_put(dns, key, ns)
                else:
                    counts["repeated_dns_queries"] += 1
            elif reply and sport == 53:
                key = (dst,dport,src,sport,ident,question)
                sent = dns.pop(key, None)
                if sent is None:
                    counts["unmatched_dns_responses"] += 1
                    continue
                elapsed = (ns-sent)/1e6
                latencies.append(elapsed)
                slow = elapsed >= slow_ms
                if slow:
                    counts["slow_dns_responses"] += 1
                add("dns_slow" if slow else "dns_response", sent, ns, elapsed)
        elif proto == 6 and len(body) >= 20:
            sport, dport, seq = struct.unpack_from("!HHI", body)
            offset = (body[12] >> 4)*4
            if offset < 20 or offset > len(body):
                counts["malformed"] += 1
                continue
            # Clear both directions on connection setup or teardown. A per-flow
            # epoch keeps this O(1) even with many observed sequence ranges.
            flow=(src,sport,dst,dport)
            peer=(dst,dport,src,sport)
            flags=body[13]
            if flags & 0x07:
                counts["connection_boundaries"] += 1
                bounded_put(tcp, ("epoch", flow), ns)
                bounded_put(tcp, ("epoch", peer), ns)
                continue
            size=len(body)-offset
            if size == 0:
                continue
            counts["tcp_payload_segments"] += 1
            if len(tcp_flows) < MAX_TRACKED:
                tcp_flows.add(flow)
            epoch = tcp.get(("epoch",flow))
            key = ("segment",flow,epoch,seq,size)
            prev=tcp.get(key)
            if prev is not None and 0 <= ns-prev <= REPEAT_WINDOW_NS:
                delta=ns-prev
                if delta < NEAR_DUP_NS:
                    counts["near_duplicate_tcp_segments"] += 1
                    continue
                counts["possible_tcp_retransmissions"] += 1
                add("tcp_repeat", ns)
            bounded_put(tcp,key,ns)
    duration=0 if base is None else round((last-base)/1e6,3)
    counts["matched_dns_responses"]=len(latencies)
    counts["dns_queries_still_unmatched"]=len(dns)
    counts["observed_tcp_payload_directions"]=len(tcp_flows)
    return {"duration_ms":duration,"slow_dns_threshold_ms":slow_ms,
            "dns_median_ms":round(statistics.median(latencies),3) if latencies else None,
            "dns_p95_ms":round(percentile(latencies,.95),3) if latencies else None,
            "counts":dict(sorted(counts.items())), "timeline":sorted(events,key=lambda e:e["start_ms"])}
