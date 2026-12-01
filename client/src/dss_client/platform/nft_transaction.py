"""Submit the single DSS nftables rule replacement against a kernel generation."""

from contextlib import contextmanager
import os
import socket
import struct

from dss_shared.policy import PolicyError


# Linux UAPI: nfnetlink.h and nf_tables.h. Nftables attributes use network
# byte order except for the comparison value copied from the skuid register.
_NETLINK_NETFILTER = 12
_NFTABLES = 10
_BATCH_BEGIN, _BATCH_END = 16, 17
_NEW_RULE, _NEW_GEN, _GET_GEN = ((_NFTABLES << 8) | value for value in (6, 15, 16))
_REQUEST, _ACK, _REPLACE = 1, 4, 0x100
_ERROR = 2
_NESTED = 0x8000
_NLMSG = struct.Struct("=IHHII")
_NLA = struct.Struct("=HH")


def _attribute(kind, value):
    length = _NLA.size + len(value)
    return _NLA.pack(length, kind) + value + b"\0" * (-length % 4)


def _u32(kind, value):
    return _attribute(kind, struct.pack("!I", value))


def _nested(kind, value):
    return _attribute(kind | _NESTED, value)


def _message(kind, sequence, flags, attributes=b"", *, family=0, subsystem=0):
    body = struct.pack("!BBH", family, 0, subsystem) + attributes
    return _NLMSG.pack(_NLMSG.size + len(body), kind, flags | _REQUEST, sequence, 0) + body


@contextmanager
def _connection():
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, _NETLINK_NETFILTER) as connection:
        connection.settimeout(5)
        connection.bind((0, 0))
        yield connection


def _responses(connection):
    while True:
        packet, sender = connection.recvfrom(65536)
        if sender != (0, 0):
            raise PolicyError("unexpected sender for nftables kernel response")
        while len(packet) >= _NLMSG.size:
            length, kind, _, sequence, _ = _NLMSG.unpack_from(packet)
            if not _NLMSG.size <= length <= len(packet):
                break
            body = packet[_NLMSG.size:length]
            if kind == _ERROR and len(body) >= 4:
                error, = struct.unpack_from("=i", body)
                if error:
                    if error == -85:  # ERESTART means the batch generation is stale.
                        raise PolicyError("the nftables ruleset changed before the kernel transaction")
                    raise PolicyError("nftables kernel transaction failed: " + os.strerror(-error))
            yield kind, sequence, body
            packet = packet[(length + 3) & ~3:]
        if packet:
            raise PolicyError("invalid nftables kernel response")


def read_generation():
    with _connection() as connection:
        connection.sendto(_message(_GET_GEN, 1, 0), (0, 0))
        kind, sequence, body = next(_responses(connection))
    if (kind, sequence) == (_NEW_GEN, 1):
        attributes = body[4:]  # Skip nfgenmsg.
        while len(attributes) >= _NLA.size:
            length, attribute = _NLA.unpack_from(attributes)
            if not _NLA.size <= length <= len(attributes):
                break
            if attribute & 0x3FFF == 1 and length == 8:  # NFTA_GEN_ID
                generation, = struct.unpack_from("!I", attributes, _NLA.size)
                if generation:
                    return generation
            attributes = attributes[(length + 3) & ~3:]
    raise PolicyError("could not obtain a nonzero nftables ruleset generation")


def _expression(name, fields=b""):
    return _nested(1, _attribute(1, name + b"\0") + _nested(2, fields))


def replace_owned_rule(table, chain, handle, uid, *, generation, revision):
    if not generation:
        raise PolicyError("cannot replace a DSS nftables rule without its ruleset generation")
    register = 1
    expressions = (
        _expression(b"meta", _u32(1, register) + _u32(2, 10))  # NFT_META_SKUID
        + _expression(b"cmp", _u32(1, register) + _u32(2, 0)  # NFT_CMP_EQ
                      + _nested(3, _attribute(1, struct.pack("=I", uid))))
        + _expression(b"counter")
        + _expression(b"immediate", _u32(1, 0)  # NFT_REG_VERDICT
                      + _nested(2, _nested(2, _u32(1, 0))))  # NFT_DATA_VERDICT, NF_DROP
    )
    rule = (_attribute(1, table.encode("ascii") + b"\0")
            + _attribute(2, chain.encode("ascii") + b"\0")
            + _attribute(3, struct.pack("!Q", handle))
            + _nested(4, expressions))
    if revision is not None:
        comment = b"DSS egress " + revision.encode("ascii") + b"\0"
        rule += _attribute(7, bytes((0, len(comment))) + comment)  # libnftnl rule comment userdata
    batch = (
        _message(_BATCH_BEGIN, 1, 0, _u32(1, generation), subsystem=_NFTABLES)
        + _message(_NEW_RULE, 2, _REPLACE | _ACK, rule, family=1)  # NFPROTO_INET
        + _message(_BATCH_END, 3, 0, subsystem=_NFTABLES)
    )
    with _connection() as connection:
        connection.sendto(batch, (0, 0))
        # The kernel sends batch errors before the queued rule ACK.
        for kind, sequence, body in _responses(connection):
            if (kind, sequence) == (_ERROR, 2) and len(body) >= 4:
                return
