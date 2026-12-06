using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.EC.Rfc8032;
using Org.BouncyCastle.Security;
using System.Security.Cryptography;

namespace Tiedragon.XmppMessenger.Core.Xmpp;

// OMEMO 2 identities are Ed25519 on the wire (XEP-0384 4.2). All signing
// primitives come from Bouncy Castle; the public birational map is RFC 7748.
public static class XmppOmemoIdentity
{
    public const string Algorithm = "Ed25519";
    public static XmppOmemoX25519KeyPair Generate(SecureRandom? random = null)
    {
        var seed = new byte[32]; var publicKey = new byte[32];
        Ed25519.GeneratePrivateKey(random ?? new SecureRandom(), seed);
        Ed25519.GeneratePublicKey(seed, 0, publicKey, 0);
        return new(Convert.ToBase64String(publicKey), Convert.ToBase64String(seed),
            XmppOmemoX25519KeyUse.Identity, Algorithm: Algorithm);
    }

    public static byte[] Sign(XmppOmemoX25519KeyPair identity, ReadOnlySpan<byte> message)
    {
        Validate(identity);
        var seed = Convert.FromBase64String(identity.PrivateKey);
        try {
            var signature = new byte[64]; var data = message.ToArray();
            Ed25519.Sign(seed, 0, data, 0, data.Length, signature, 0);
            return signature;
        } finally { CryptographicOperations.ZeroMemory(seed); }
    }

    public static bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
    {
        if (publicKey.Length != 32 || signature.Length != 64) return false;
        var key = publicKey.ToArray();
        return Ed25519.ValidatePublicKeyFull(key, 0)
            && Ed25519.Verify(signature.ToArray(), 0, key, 0, message.ToArray(), 0, message.Length);
    }

    public static byte[] ToCurvePrivate(XmppOmemoX25519KeyPair identity)
    {
        Validate(identity);
        var seed = Convert.FromBase64String(identity.PrivateKey);
        var digest = SHA512.HashData(seed);
        try {
            var scalar = digest.AsSpan(0, 32).ToArray();
            scalar[0] &= 248; scalar[31] &= 127; scalar[31] |= 64;
            return scalar;
        } finally { CryptographicOperations.ZeroMemory(seed); CryptographicOperations.ZeroMemory(digest); }
    }

    public static byte[] ToCurvePublic(string encoded)
    {
        var key = Convert.FromBase64String(encoded);
        if (key.Length != 32 || !Ed25519.ValidatePublicKeyFull(key, 0))
            throw new CryptographicException("Invalid Ed25519 OMEMO identity.");
        key[31] &= 127;
        Array.Reverse(key);
        var y = new BigInteger(1, key);
        var p = BigInteger.One.ShiftLeft(255).Subtract(BigInteger.ValueOf(19));
        var u = BigInteger.One.Add(y).Multiply(BigInteger.One.Subtract(y).Mod(p).ModInverse(p)).Mod(p);
        var bigEndian = u.ToByteArrayUnsigned(); var result = new byte[32];
        for (var i = 0; i < bigEndian.Length; ++i) result[i] = bigEndian[bigEndian.Length - 1 - i];
        return result;
    }

    public static void Validate(XmppOmemoX25519KeyPair identity)
    {
        if (identity.KeyUse != XmppOmemoX25519KeyUse.Identity || identity.Algorithm != Algorithm)
            throw new CryptographicException("Legacy/unmarked identity: create or explicitly migrate an Ed25519 OMEMO 2 device.");
        var seed = Convert.FromBase64String(identity.PrivateKey); var actual = new byte[32];
        try {
            if (seed.Length != 32) throw new CryptographicException("Invalid Ed25519 seed length.");
            Ed25519.GeneratePublicKey(seed, 0, actual, 0);
            if (!CryptographicOperations.FixedTimeEquals(actual, Convert.FromBase64String(identity.PublicKey)))
                throw new CryptographicException("OMEMO identity key pair does not match.");
        } finally { CryptographicOperations.ZeroMemory(seed); }
    }
}
