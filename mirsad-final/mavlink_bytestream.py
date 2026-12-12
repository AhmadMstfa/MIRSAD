"""Pull a message-ID sequence out of raw MAVLink bytes.

Sources: .pcap/.pcapng captures (MAVLink over UDP) and .tlog/.bin/.mavlink
recordings from Mission Planner, QGroundControl or SITL.

Only the message ID matters here, so the framing is parsed by hand instead of
running a full pymavlink parser with a dialect state machine. Both MAVLink
versions are handled.

  v2: [0xFD][LEN][INCOMPAT][COMPAT][SEQ][SYSID][COMPID][MSGID x3][PAYLOAD][CRC] (+ 13 bytes signature)
  v1: [0xFE][LEN][SEQ][SYSID][COMPID][MSGID][PAYLOAD][CRC]

CRCs are not checked. We care about ID frequency and order, not payloads, and
a bad byte only costs a resync.
"""

import struct

MAGIC_V1 = 0xFE
MAGIC_V2 = 0xFD


def extract_msg_ids_from_bytes(data: bytes) -> list:
    """Walk a byte buffer and extract every message ID found, in order."""
    ids = []
    i = 0
    n = len(data)

    while i < n:
        byte = data[i]

        if byte == MAGIC_V2 and i + 10 <= n:
            payload_len = data[i + 1]
            incompat_flags = data[i + 2]
            msgid = data[i + 7] | (data[i + 8] << 8) | (data[i + 9] << 16)
            signed = bool(incompat_flags & 0x01)
            frame_len = 10 + payload_len + 2 + (13 if signed else 0)
            if i + frame_len <= n and 0 <= msgid < 16777216:
                ids.append(msgid)
                i += frame_len
                continue

        elif byte == MAGIC_V1 and i + 6 <= n:
            payload_len = data[i + 1]
            msgid = data[i + 5]
            frame_len = 6 + payload_len + 2
            if i + frame_len <= n:
                ids.append(msgid)
                i += frame_len
                continue

        i += 1  # not a frame start: shift one byte and resync

    return ids


def extract_msg_ids_from_pcap(path: str) -> list:
    """Open a .pcap/.pcapng file, extract UDP/TCP payloads in time order,
    and pull a message-ID sequence from them as one continuous stream."""
    from scapy.all import rdpcap
    from scapy.layers.inet import UDP, TCP

    packets = rdpcap(path)
    all_ids = []
    for pkt in packets:
        payload = None
        if pkt.haslayer(UDP) and pkt.haslayer('Raw'):
            payload = bytes(pkt['Raw'].load)
        elif pkt.haslayer(TCP) and pkt.haslayer('Raw'):
            payload = bytes(pkt['Raw'].load)
        if payload:
            all_ids.extend(extract_msg_ids_from_bytes(payload))
    return all_ids


def extract_msg_ids_from_file(path: str) -> list:
    """For raw .tlog/.bin/.mavlink files (contiguous bytes, no network framing)."""
    with open(path, 'rb') as f:
        data = f.read()
    return extract_msg_ids_from_bytes(data)
