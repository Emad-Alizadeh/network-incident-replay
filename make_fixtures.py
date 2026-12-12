"""Generate two deterministic, documentation-address-only captures; never sends packets."""
from pathlib import Path
import ipaddress
import struct

EPOCH = 1_700_000_000
CLIENT = ipaddress.IPv4Address("192.0.2.10").packed
DNS = ipaddress.IPv4Address("192.0.2.53").packed
SERVER = ipaddress.IPv4Address("198.51.100.20").packed
MAC_CLIENT = bytes.fromhex("020000000010")
MAC_GATEWAY = bytes.fromhex("020000000001")


def checksum(b):
    b = b + b"\0" * (len(b) % 2)
    s = sum((b[i] << 8) | b[i+1] for i in range(0,len(b),2))
    while s >> 16:
        s = (s & 0xFFFF)+(s >> 16)
    return (~s) & 0xFFFF


def ip_frame(src,dst,proto,payload,n):
    head=struct.pack("!BBHHHBBH4s4s",0x45,0,20+len(payload),n,0x4000,64,proto,0,src,dst)
    head=head[:10]+struct.pack("!H",checksum(head))+head[12:]
    macs=MAC_GATEWAY+MAC_CLIENT if src==CLIENT else MAC_CLIENT+MAC_GATEWAY
    return macs+b"\x08\x00"+head+payload


def dns_frame(n, reply):
    qname=b"\x03lab\x07example\0"
    query=qname+struct.pack("!HH",1,1)
    if reply:
        header=struct.pack("!6H",0x3E10,0x8180,1,1,0,0)
        answer=b"\xc0\x0c"+struct.pack("!HHIH",1,1,60,4)+SERVER
        src,dst,sp,dp=DNS,CLIENT,53,53010
    else:
        header=struct.pack("!6H",0x3E10,0x0100,1,0,0,0)
        answer=b""
        src,dst,sp,dp=CLIENT,DNS,53010,53
    app=header+query+answer
    # UDP checksum of zero is valid for IPv4.
    return ip_frame(src,dst,17,struct.pack("!4H",sp,dp,len(app)+8,0)+app,n)


def tcp_frame(n, to_server, seq, ack, flags, app=b""):
    src,dst=(CLIENT,SERVER) if to_server else (SERVER,CLIENT)
    sp,dp=(49152,443) if to_server else (443,49152)
    header=struct.pack("!HHIIBBHHH",sp,dp,seq,ack,5<<4,flags,16384,0,0)
    pseudo=struct.pack("!4s4sBBH",src,dst,0,6,len(header)+len(app))
    header=header[:16]+struct.pack("!H",checksum(pseudo+header+app))+header[18:]
    return ip_frame(src,dst,6,header+app,n)


def records(incident):
    n=3
    yield 0,dns_frame(1,False)
    yield (230 if incident else 24),dns_frame(2,True)
    base=300 if incident else 55
    yield base,tcp_frame(n,True,1000,0,0x02)
    yield base+8,tcp_frame(n+1,False,3000,1001,0x12)
    yield base+9,tcp_frame(n+2,True,1001,3001,0x10)
    payload=bytes(32)
    yield base+20,tcp_frame(n+3,True,1001,3001,0x18,payload)
    if incident:
        yield base+230,tcp_frame(n+4,True,1001,3001,0x18,payload)
    yield base+(240 if incident else 33),tcp_frame(n+5,False,3001,1033,0x10)
    yield base+(265 if incident else 60),tcp_frame(n+6,True,1033,3001,0x11)
    yield base+(270 if incident else 65),tcp_frame(n+7,False,3001,1034,0x10)


def classic(frames):
    yield struct.pack("<IHHiiII",0xa1b2c3d4,2,4,0,0,65535,1)
    for ms, frame in frames:
        sec, fraction=divmod(ms,1000)
        yield struct.pack("<IIII",EPOCH+sec,fraction*1000,len(frame),len(frame))+frame


def block(kind, body):
    body += bytes((-len(body))%4)
    length=len(body)+12
    return struct.pack("<II",kind,length)+body+struct.pack("<I",length)


def pcapng(frames):
    yield block(0x0A0D0D0A,struct.pack("<IHHq",0x1a2b3c4d,1,0,-1))
    yield block(1,struct.pack("<HHI",1,0,65535))
    for ms,frame in frames:
        time=EPOCH*10**6+ms*1000
        yield block(6,struct.pack("<IIIII",0,time>>32,time&0xFFFFFFFF,len(frame),len(frame))+frame)


def main():
    out=Path(__file__).parent/"fixtures"
    out.mkdir(exist_ok=True)
    (out/"baseline.pcap").write_bytes(b"".join(classic(records(False))))
    (out/"incident.pcapng").write_bytes(b"".join(pcapng(records(True))))


if __name__=="__main__":
    main()
