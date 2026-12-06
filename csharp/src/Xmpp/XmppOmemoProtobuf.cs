using System.Collections.Generic;

namespace Tiedragon.XmppMessenger.Core.Xmpp;

/// <summary>
/// Minimal protobuf (proto2 wire format) codec for the three OMEMO 2 ratchet
/// messages defined in XEP-0384 §12. Only the fields OMEMO uses are supported, so
/// no external protobuf dependency is needed. Verified byte-for-byte against the
/// reference output of the canonical twomemo library (see the C# tests and
/// <c>tools/omemo-twomemo-oracle.py</c>).
///
///   OMEMOMessage              { uint32 n=1; uint32 pn=2; bytes dh_pub=3; bytes ciphertext=4; }
///   OMEMOAuthenticatedMessage { bytes mac=1; bytes message=2; }
///   OMEMOKeyExchange          { uint32 pk_id=1; uint32 spk_id=2; bytes ik=3; bytes ek=4; bytes message=5; }
/// </summary>
public static class XmppOmemoProtobuf
{
    private const int WireVarint = 0;
    private const int WireLengthDelimited = 2;

    public static byte[] EncodeMessage(XmppOmemoProtoMessage message)
    {
        ArgumentNullException.ThrowIfNull(message);
        var buffer = new List<byte>();
        WriteUInt32(buffer, 1, message.N);
        WriteUInt32(buffer, 2, message.Pn);
        WriteBytes(buffer, 3, message.DhPub);
        if (message.Ciphertext is not null)
        {
            WriteBytes(buffer, 4, message.Ciphertext);
        }

        return buffer.ToArray();
    }

    public static XmppOmemoProtoMessage DecodeMessage(ReadOnlySpan<byte> data)
    {
        uint n = 0;
        uint pn = 0;
        byte[] dhPub = [];
        byte[]? ciphertext = null;
        var reader = new ProtoReader(data);
        var seen = new HashSet<int>();
        while (reader.TryReadField(out var field, out var wireType))
        {
            if (!seen.Add(field)) throw new FormatException("Duplicate protobuf field.");
            switch (field)
            {
                case 1: n = reader.ReadUInt32(wireType); break;
                case 2: pn = reader.ReadUInt32(wireType); break;
                case 3: dhPub = reader.ReadBytes(wireType); break;
                case 4: ciphertext = reader.ReadBytes(wireType); break;
                default: reader.SkipField(wireType); break;
            }
        }

        if (!new[] { 1, 2, 3 }.All(seen.Contains)) throw new FormatException("Incomplete OMEMOMessage.");
        return new XmppOmemoProtoMessage(n, pn, dhPub, ciphertext);
    }

    public static byte[] EncodeAuthenticatedMessage(XmppOmemoProtoAuthenticatedMessage message)
    {
        ArgumentNullException.ThrowIfNull(message);
        var buffer = new List<byte>();
        WriteBytes(buffer, 1, message.Mac);
        WriteBytes(buffer, 2, message.Message);
        return buffer.ToArray();
    }

    public static XmppOmemoProtoAuthenticatedMessage DecodeAuthenticatedMessage(ReadOnlySpan<byte> data)
    {
        byte[] mac = [];
        byte[] message = [];
        var reader = new ProtoReader(data);
        var seen = new HashSet<int>();
        while (reader.TryReadField(out var field, out var wireType))
        {
            if (!seen.Add(field)) throw new FormatException("Duplicate protobuf field.");
            switch (field)
            {
                case 1: mac = reader.ReadBytes(wireType); break;
                case 2: message = reader.ReadBytes(wireType); break;
                default: reader.SkipField(wireType); break;
            }
        }

        if (!new[] { 1, 2 }.All(seen.Contains)) throw new FormatException("Incomplete authenticated message.");
        return new XmppOmemoProtoAuthenticatedMessage(mac, message);
    }

    public static byte[] EncodeKeyExchange(XmppOmemoProtoKeyExchange keyExchange)
    {
        ArgumentNullException.ThrowIfNull(keyExchange);
        var buffer = new List<byte>();
        WriteUInt32(buffer, 1, keyExchange.PreKeyId);
        WriteUInt32(buffer, 2, keyExchange.SignedPreKeyId);
        WriteBytes(buffer, 3, keyExchange.IdentityKey);
        WriteBytes(buffer, 4, keyExchange.EphemeralKey);
        WriteBytes(buffer, 5, keyExchange.Message);
        return buffer.ToArray();
    }

    public static XmppOmemoProtoKeyExchange DecodeKeyExchange(ReadOnlySpan<byte> data)
    {
        uint preKeyId = 0;
        uint signedPreKeyId = 0;
        byte[] ik = [];
        byte[] ek = [];
        byte[] message = [];
        var reader = new ProtoReader(data);
        var seen = new HashSet<int>();
        while (reader.TryReadField(out var field, out var wireType))
        {
            if (!seen.Add(field)) throw new FormatException("Duplicate protobuf field.");
            switch (field)
            {
                case 1: preKeyId = reader.ReadUInt32(wireType); break;
                case 2: signedPreKeyId = reader.ReadUInt32(wireType); break;
                case 3: ik = reader.ReadBytes(wireType); break;
                case 4: ek = reader.ReadBytes(wireType); break;
                case 5: message = reader.ReadBytes(wireType); break;
                default: reader.SkipField(wireType); break;
            }
        }

        if (!new[] { 1, 2, 3, 4, 5 }.All(seen.Contains) || preKeyId == 0 || signedPreKeyId == 0
            || preKeyId > int.MaxValue || signedPreKeyId > int.MaxValue) throw new FormatException("Incomplete/invalid key exchange.");
        return new XmppOmemoProtoKeyExchange(preKeyId, signedPreKeyId, ik, ek, message);
    }

    private static void WriteUInt32(List<byte> buffer, int field, uint value)
    {
        WriteTag(buffer, field, WireVarint);
        WriteVarint(buffer, value);
    }

    private static void WriteBytes(List<byte> buffer, int field, byte[] value)
    {
        WriteTag(buffer, field, WireLengthDelimited);
        WriteVarint(buffer, (ulong)value.Length);
        buffer.AddRange(value);
    }

    private static void WriteTag(List<byte> buffer, int field, int wireType)
    {
        WriteVarint(buffer, ((ulong)field << 3) | (uint)wireType);
    }

    private static void WriteVarint(List<byte> buffer, ulong value)
    {
        while (value >= 0x80)
        {
            buffer.Add((byte)(value | 0x80));
            value >>= 7;
        }

        buffer.Add((byte)value);
    }

    private ref struct ProtoReader
    {
        private readonly ReadOnlySpan<byte> _data;
        private int _position;

        public ProtoReader(ReadOnlySpan<byte> data)
        {
            if (data.Length > 1024 * 1024) throw new FormatException("Oversized OMEMO protobuf.");
            _data = data;
            _position = 0;
        }

        public bool TryReadField(out int field, out int wireType)
        {
            if (_position >= _data.Length)
            {
                field = 0;
                wireType = 0;
                return false;
            }

            var tag = ReadVarint();
            if ((tag >> 3) == 0 || (tag >> 3) >= (1UL << 29)) throw new FormatException("Invalid protobuf tag.");
            field = (int)(tag >> 3);
            wireType = (int)(tag & 0x7);
            return true;
        }

        public ulong ReadVarint()
        {
            ulong result = 0;
            var shift = 0;
            while (true)
            {
                if (_position >= _data.Length)
                {
                    throw new FormatException("Truncated protobuf varint.");
                }

                var current = _data[_position++];
                if (shift == 63 && current > 1) throw new FormatException("Protobuf varint overflow.");
                result |= (ulong)(current & 0x7f) << shift;
                if ((current & 0x80) == 0)
                {
                    return result;
                }

                shift += 7;
                if (shift >= 64)
                {
                    throw new FormatException("Protobuf varint is too long.");
                }
            }
        }

        public uint ReadUInt32(int wireType)
        {
            if (wireType != WireVarint) throw new FormatException("Wrong protobuf scalar wire type.");
            var value = ReadVarint();
            if (value > uint.MaxValue) throw new FormatException("Protobuf uint32 overflow.");
            return (uint)value;
        }

        public byte[] ReadBytes(int wireType = WireLengthDelimited)
        {
            if (wireType != WireLengthDelimited) throw new FormatException("Wrong protobuf bytes wire type.");
            var size = ReadVarint();
            if (size > int.MaxValue) throw new FormatException("Oversized protobuf field.");
            var length = (int)size;
            if (length > _data.Length - _position)
            {
                throw new FormatException("Truncated protobuf length-delimited field.");
            }

            var bytes = _data.Slice(_position, length).ToArray();
            _position += length;
            return bytes;
        }

        public void SkipField(int wireType)
        {
            switch (wireType)
            {
                case WireVarint: ReadVarint(); break;
                case WireLengthDelimited: ReadBytes(); break;
                case 1: _position += 8; break; // 64-bit
                case 5: _position += 4; break; // 32-bit
                default: throw new FormatException($"Unsupported protobuf wire type {wireType}.");
            }
            if (_position > _data.Length) throw new FormatException("Truncated protobuf fixed field.");
        }
    }
}

public sealed record XmppOmemoProtoMessage(uint N, uint Pn, byte[] DhPub, byte[]? Ciphertext);

public sealed record XmppOmemoProtoAuthenticatedMessage(byte[] Mac, byte[] Message);

public sealed record XmppOmemoProtoKeyExchange(
    uint PreKeyId,
    uint SignedPreKeyId,
    byte[] IdentityKey,
    byte[] EphemeralKey,
    byte[] Message);
