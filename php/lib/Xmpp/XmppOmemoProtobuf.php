<?php
declare(strict_types=1);

namespace Tiedragon\Xmpp;

use InvalidArgumentException;

/**
 * Minimale protobuf (proto2 wire format) codec voor de drie OMEMO 2-ratchet-
 * berichten uit XEP-0384 §12. Alleen de velden die OMEMO gebruikt, zonder externe
 * afhankelijkheid. Byte-identiek aan de canonieke twomemo-output (zie
 * php/tests/omemo-protobuf-smoke.php en tools/omemo-twomemo-oracle.py).
 *
 *   OMEMOMessage              { uint32 n=1; uint32 pn=2; bytes dh_pub=3; bytes ciphertext=4; }
 *   OMEMOAuthenticatedMessage { bytes mac=1; bytes message=2; }
 *   OMEMOKeyExchange          { uint32 pk_id=1; uint32 spk_id=2; bytes ik=3; bytes ek=4; bytes message=5; }
 */
final class XmppOmemoProtobuf
{
    public static function encodeMessage(int $n, int $pn, string $dhPub, ?string $ciphertext): string
    {
        $out = self::uint32Field(1, $n) . self::uint32Field(2, $pn) . self::bytesField(3, $dhPub);
        if ($ciphertext !== null) {
            $out .= self::bytesField(4, $ciphertext);
        }

        return $out;
    }

    /**
     * @return array{n:int,pn:int,dhPub:string,ciphertext:?string}
     */
    public static function decodeMessage(string $data): array
    {
        $pos = 0;
        $length = strlen($data);
        $seen = [];
        $n = 0;
        $pn = 0;
        $dhPub = '';
        $ciphertext = null;
        while ($pos < $length) {
            [$field, $wire] = self::readTag($data, $pos);
            if (isset($seen[$field])) throw new InvalidArgumentException("Duplicate protobuf field.");
            $seen[$field] = true;
            switch ($field) {
                case 1: self::requireWire($wire, 0); $n = self::readVarint($data, $pos); if ($n > 0xffffffff) throw new InvalidArgumentException("Counter overflow."); break;
                case 2: self::requireWire($wire, 0); $pn = self::readVarint($data, $pos); if ($pn > 0xffffffff) throw new InvalidArgumentException("Counter overflow."); break;
                case 3: self::requireWire($wire, 2); $dhPub = self::readBytes($data, $pos); break;
                case 4: self::requireWire($wire, 2); $ciphertext = self::readBytes($data, $pos); break;
                default: self::skip($data, $pos, $wire); break;
            }
        }

        foreach ([1, 2, 3] as $required) if (!isset($seen[$required])) throw new InvalidArgumentException('Incomplete ratchet message.');
        return ['n' => $n, 'pn' => $pn, 'dhPub' => $dhPub, 'ciphertext' => $ciphertext];
    }

    public static function encodeAuthenticatedMessage(string $mac, string $message): string
    {
        return self::bytesField(1, $mac) . self::bytesField(2, $message);
    }

    /**
     * @return array{mac:string,message:string}
     */
    public static function decodeAuthenticatedMessage(string $data): array
    {
        $pos = 0;
        $length = strlen($data);
        $seen = [];
        $mac = '';
        $message = '';
        while ($pos < $length) {
            [$field, $wire] = self::readTag($data, $pos);
            if (isset($seen[$field])) throw new InvalidArgumentException("Duplicate protobuf field.");
            $seen[$field] = true;
            switch ($field) {
                case 1: self::requireWire($wire, 2); $mac = self::readBytes($data, $pos); break;
                case 2: self::requireWire($wire, 2); $message = self::readBytes($data, $pos); break;
                default: self::skip($data, $pos, $wire); break;
            }
        }

        foreach ([1, 2] as $required) if (!isset($seen[$required])) throw new InvalidArgumentException('Incomplete authenticated message.');
        return ['mac' => $mac, 'message' => $message];
    }

    public static function encodeKeyExchange(int $preKeyId, int $signedPreKeyId, string $ik, string $ek, string $message): string
    {
        return self::uint32Field(1, $preKeyId)
            . self::uint32Field(2, $signedPreKeyId)
            . self::bytesField(3, $ik)
            . self::bytesField(4, $ek)
            . self::bytesField(5, $message);
    }

    public static function decodeKeyExchange(string $data): array
    {
        $pos = 0; $fields = []; $seen = [];
        while ($pos < strlen($data)) {
            [$field, $wire] = self::readTag($data, $pos);
            if (isset($seen[$field])) throw new InvalidArgumentException('Duplicate protobuf field.');
            $seen[$field] = true;
            if ($field === 1 || $field === 2) {
                self::requireWire($wire, 0); $fields[$field] = self::readVarint($data, $pos);
            } elseif ($field >= 3 && $field <= 5) {
                self::requireWire($wire, 2); $fields[$field] = self::readBytes($data, $pos);
            } else self::skip($data, $pos, $wire);
        }
        foreach ([1, 2, 3, 4, 5] as $required) if (!isset($fields[$required])) throw new InvalidArgumentException('Incomplete key exchange.');
        if ($fields[1] < 1 || $fields[1] > 0x7fffffff || $fields[2] < 1 || $fields[2] > 0x7fffffff)
            throw new InvalidArgumentException('Invalid prekey id.');
        return ['preKeyId' => $fields[1], 'signedPreKeyId' => $fields[2], 'identityKey' => $fields[3], 'ephemeralKey' => $fields[4], 'message' => $fields[5]];
    }

    private static function requireWire(int $actual, int $expected): void
    {
        if ($actual !== $expected) throw new InvalidArgumentException('Wrong protobuf wire type.');
    }

    private static function uint32Field(int $field, int $value): string
    {
        if ($value < 0 || $value > 0xffffffff) throw new InvalidArgumentException('uint32 out of range.');
        return self::varint(($field << 3) | 0) . self::varint($value);
    }

    private static function bytesField(int $field, string $value): string
    {
        return self::varint(($field << 3) | 2) . self::varint(strlen($value)) . $value;
    }

    private static function varint(int $value): string
    {
        $out = '';
        while ($value >= 0x80) {
            $out .= chr(($value & 0x7f) | 0x80);
            $value >>= 7;
        }
        $out .= chr($value);

        return $out;
    }

    /**
     * @return array{0:int,1:int} field number and wire type
     */
    private static function readTag(string $data, int &$pos): array
    {
        if (strlen($data) > 1024 * 1024) throw new InvalidArgumentException('Oversized OMEMO protobuf.');
        $tag = self::readVarint($data, $pos);
        if (($tag >> 3) < 1 || ($tag >> 3) >= (1 << 29)) throw new InvalidArgumentException('Invalid protobuf tag.');

        return [$tag >> 3, $tag & 0x7];
    }

    private static function readVarint(string $data, int &$pos): int
    {
        $result = 0;
        $shift = 0;
        $length = strlen($data);
        while (true) {
            if ($pos >= $length) {
                throw new InvalidArgumentException('Truncated protobuf varint.');
            }

            $byte = ord($data[$pos++]);
            if ($shift >= 63) throw new InvalidArgumentException('Varint overflow.');
            $result |= ($byte & 0x7f) << $shift;
            if (($byte & 0x80) === 0) {
                return $result;
            }

            $shift += 7;
            if ($shift >= 64) {
                throw new InvalidArgumentException('Protobuf varint is too long.');
            }
        }
    }

    private static function readBytes(string $data, int &$pos): string
    {
        $length = self::readVarint($data, $pos);
        if ($length < 0 || $pos + $length > strlen($data)) {
            throw new InvalidArgumentException('Truncated protobuf length-delimited field.');
        }

        $out = substr($data, $pos, $length);
        $pos += $length;

        return $out;
    }

    private static function skip(string $data, int &$pos, int $wire): void
    {
        switch ($wire) {
            case 0: self::readVarint($data, $pos); break;
            case 2: self::readBytes($data, $pos); break;
            case 1: $pos += 8; break;
            case 5: $pos += 4; break;
            default: throw new InvalidArgumentException('Unsupported protobuf wire type ' . $wire . '.');
        }
        if ($pos > strlen($data)) throw new InvalidArgumentException('Truncated fixed field.');
    }
}
