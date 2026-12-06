using System.Security.Cryptography;
using System.Text;

namespace Tiedragon.XmppMessenger.Core.Xmpp;

/// <summary>
/// OMEMO 2 payload/content encryption as defined in XEP-0384 §4.4: AES-256-CBC
/// with HMAC-SHA-256, using encrypt-then-MAC.
///
/// A fresh 32-byte content key is expanded with HKDF-SHA-256 (salt = 32 zero
/// bytes, info = "OMEMO Payload") into an 80-byte block that is split into a
/// 32-byte AES-256 key, a 32-byte HMAC key and a 16-byte IV. The IV is derived,
/// never transmitted. The HMAC-SHA-256 over the ciphertext is truncated to its
/// first 16 bytes. The transported "payload secret" is the 32-byte content key
/// followed by the 16-byte HMAC (48 bytes total), so a recipient can both
/// decrypt and authenticate. This matches the wire format of existing OMEMO
/// clients (Conversations, Dino, Gajim); earlier versions used AES-GCM, which is
/// not interoperable.
/// </summary>
public static class XmppOmemoPayloadCrypto
{
    public const int PayloadKeySize = 32;
    public const int MacSize = 16;
    public const int PayloadSecretSize = PayloadKeySize + MacSize;

    private const int HkdfOutputSize = 80;
    private const int EncryptionKeySize = 32;
    private const int AuthenticationKeySize = 32;
    private const int IvSize = 16;
    private const string PayloadInfo = "OMEMO Payload";

    public static XmppOmemoPayloadCipher EncryptString(string text, Encoding? encoding = null)
    {
        ArgumentNullException.ThrowIfNull(text);
        return Encrypt((encoding ?? Encoding.UTF8).GetBytes(text));
    }

    public static XmppOmemoPayloadCipher Encrypt(ReadOnlySpan<byte> plaintext)
    {
        return Encrypt(plaintext, RandomNumberGenerator.GetBytes(PayloadKeySize));
    }

    public static XmppOmemoPayloadCipher Encrypt(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> payloadKey)
    {
        ValidatePayloadKey(payloadKey);
        var material = DeriveMaterial(payloadKey);

        byte[] ciphertext;
        using (var aes = Aes.Create())
        {
            aes.Key = material.EncryptionKey;
            ciphertext = aes.EncryptCbc(plaintext, material.Iv, PaddingMode.PKCS7);
        }

        var mac = ComputeMac(material.AuthenticationKey, ciphertext);

        var secret = new byte[PayloadSecretSize];
        payloadKey.CopyTo(secret);
        mac.CopyTo(secret.AsSpan(PayloadKeySize));

        return new XmppOmemoPayloadCipher(
            Convert.ToBase64String(ciphertext),
            Convert.ToBase64String(secret));
    }

    public static byte[] Decrypt(XmppOmemoPayloadCipher cipher)
    {
        ArgumentNullException.ThrowIfNull(cipher);
        return Decrypt(
            Convert.FromBase64String(cipher.Payload),
            Convert.FromBase64String(cipher.PayloadSecret));
    }

    public static byte[] Decrypt(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> payloadSecret)
    {
        if (payloadSecret.Length != PayloadSecretSize)
        {
            throw new ArgumentException(
                $"The OMEMO payload secret must be {PayloadSecretSize} bytes (key followed by HMAC).",
                nameof(payloadSecret));
        }

        var payloadKey = payloadSecret[..PayloadKeySize];
        var expectedMac = payloadSecret.Slice(PayloadKeySize, MacSize);
        var material = DeriveMaterial(payloadKey);

        var actualMac = ComputeMac(material.AuthenticationKey, ciphertext);
        if (!CryptographicOperations.FixedTimeEquals(actualMac, expectedMac))
        {
            throw new CryptographicException("The OMEMO payload HMAC does not match.");
        }

        using var aes = Aes.Create();
        aes.Key = material.EncryptionKey;
        return aes.DecryptCbc(ciphertext, material.Iv, PaddingMode.PKCS7);
    }

    public static string DecryptToString(XmppOmemoPayloadCipher cipher, Encoding? encoding = null)
    {
        return (encoding ?? Encoding.UTF8).GetString(Decrypt(cipher));
    }

    private static PayloadMaterial DeriveMaterial(ReadOnlySpan<byte> payloadKey)
    {
        var output = HKDF.DeriveKey(
            HashAlgorithmName.SHA256,
            payloadKey.ToArray(),
            HkdfOutputSize,
            new byte[32],
            Encoding.ASCII.GetBytes(PayloadInfo));

        return new PayloadMaterial(
            output[..EncryptionKeySize],
            output[EncryptionKeySize..(EncryptionKeySize + AuthenticationKeySize)],
            output[(EncryptionKeySize + AuthenticationKeySize)..]);
    }

    private static byte[] ComputeMac(byte[] authenticationKey, ReadOnlySpan<byte> ciphertext)
    {
        var full = HMACSHA256.HashData(authenticationKey, ciphertext);
        return full[..MacSize];
    }

    private static void ValidatePayloadKey(ReadOnlySpan<byte> payloadKey)
    {
        if (payloadKey.Length != PayloadKeySize)
        {
            throw new ArgumentException($"The OMEMO payload key must be {PayloadKeySize} bytes.", nameof(payloadKey));
        }
    }

    private readonly record struct PayloadMaterial(byte[] EncryptionKey, byte[] AuthenticationKey, byte[] Iv);
}

public sealed record XmppOmemoPayloadCipher(string Payload, string PayloadSecret);
