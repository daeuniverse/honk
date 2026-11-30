"""Guest-only wire oracle. stdout describes TX input; capture validates final peer bytes."""
import socket
import struct
import sys


def fold(data):
    data += b"\0" * (len(data) % 2)
    value = sum(x for (x,) in struct.iter_unpack("!H", data))
    while value >> 16:
        value = (value & 65535) + (value >> 16)
    return value


def word(n):
    return struct.pack("!H", n)


def cases():
    mac = bytes.fromhex("020000000002020000000001")
    for tags in [b"", bytes.fromhex("81000007"), bytes.fromhex("88a8000981000007")]:
        for v6 in [False, True]:
            af = socket.AF_INET6 if v6 else socket.AF_INET
            src, dst = (socket.inet_pton(af, a) for a in (("2001:db8::1", "2001:db8::2") if v6 else ("192.0.2.1", "192.0.2.2")))
            eth = mac + tags + word(0x86dd if v6 else 0x800)
            def pseudo(proto, n):
                return src + dst + (struct.pack("!I3xB", n, proto) if v6 else struct.pack("!BBH", 0, proto, n))
            def ip(proto, data, frag=0):
                if v6:
                    return struct.pack("!IHBB", 6 << 28, len(data), proto, 64) + src + dst + data
                h = struct.pack("!BBHHHBBH", 0x45, 0, 20+len(data), 1234, frag, 64, proto, 0) + src + dst
                return h[:10]+word(65535-fold(h))+h[12:]+data
            for proto, off in [(6,16), (17,6)]:
                data = b"A5: independent peer bytes!"
                zero_case = proto == 17 and len(tags) == 8
                if zero_case: data = bytes(2)
                h = (struct.pack("!HHIIHHHH", 31010, 32120, 103, 412, 0x5018, 4096, 0, 0) if proto == 6
                     else struct.pack("!HHHH", 31010, 32120, len(data)+8, 0))
                if zero_case: data = word(65535-fold(pseudo(proto, len(h)+2)+h+data))
                seg = h + data
                full = 65535-fold(pseudo(proto,len(seg))+seg)
                if proto == 17 and not full: full=65535
                for partial in [True,False]:
                    seed = fold(pseudo(proto,len(seg))) if partial else full
                    tx = seg[:off]+word(seed)+seg[off+2:]; wire = seg[:off]+word(full)+seg[off+2:]
                    yield eth+ip(proto,tx),eth+ip(proto,wire),len(eth),(40 if v6 else 20) if partial else 0,off if partial else 0
            proto = 58 if v6 else 1
            echo = (b"\x80" if v6 else b"\x08") + bytes.fromhex("00000024680001") + b"A5 diagnostic echo"
            ck = 65535-fold((pseudo(proto,len(echo)) if v6 else b"")+echo)
            pkt = eth+ip(proto,echo[:2]+word(ck)+echo[4:]);yield pkt,pkt,len(eth),0,0
            data = b"A5 fragment payload with odd size"
            udp=struct.pack("!HHHH",31011,32121,len(data)+8,0)+data
            udp=udp[:6]+word((65535-fold(pseudo(17,len(udp))+udp)) or 65535)+udp[8:]
            for pos,content,more in [(0,udp[:24],True),(24,udp[24:],False)]:
                pkt=eth+(ip(44, struct.pack("!BBHI",17,0,pos|int(more),1234)+content) if v6 else ip(17,content,(0x2000 if more else 0)|pos//8))
                yield pkt,pkt,len(eth),0,0


with socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(3)) as peer:
    peer.bind(("a5peer",0)); peer.setsockopt(263,8,1);peer.settimeout(4)
    for i,(tx,wire,l2,start,off) in enumerate(cases()):
        print(l2,start,off,tx.hex(),flush=True)
        while True:
            packet,ancillary,_,addr=peer.recvmsg(65535,256)
            if addr[2] == 4 or packet[:12] != wire[:12]:continue
            for level,kind,aux in ancillary:
                if (level,kind)==(263,8):
                    status,_,_,_,_,tci,tpid=struct.unpack_from("=IIIHHHH",aux)
                    if status & (1<<4):packet=packet[:12]+word(tpid if status & (1<<6) else 0x8100)+word(tci)+packet[12:]
            assert packet==wire.ljust(60,b"\0"),(i,packet.hex(),wire.hex())
            print(f"TXMD_PEER row={i} l2={l2} start={start} offset={off} before={tx.hex()} received={packet.hex()}",file=sys.stderr,flush=True);break
    print("VERIFIED",i+1,flush=True)
