using System.Security.Cryptography;
using System.Xml.Linq;
using Org.BouncyCastle.Math.EC.Rfc7748;
using Tiedragon.XmppMessenger.Core.Xmpp;

internal static class AuditReadinessTests
{
    private static void Check(bool ok) { if (!ok) throw new Exception("Audit readiness assertion failed."); }
    private static void Reject<T>(Action action) where T : Exception
    {
        try { action(); } catch (T) { return; }
        throw new Exception("Expected rejection: " + typeof(T).Name);
    }
    private static async Task RejectAsync(Func<Task> action)
    {
        try { await action(); }
        catch (Exception ex) when (ex is CryptographicException or FormatException or InvalidOperationException) { return; }
        throw new Exception("Malformed/untrusted message was accepted.");
    }

    public static void IdentityAndSignatures()
    {
        var identity = XmppOmemoX3DhAgreement.GenerateIdentityKeyPair();
        var curvePrivate = XmppOmemoIdentity.ToCurvePrivate(identity); var curvePublic = new byte[32];
        X25519.GeneratePublicKey(curvePrivate, 0, curvePublic, 0);
        Check(curvePublic.SequenceEqual(XmppOmemoIdentity.ToCurvePublic(identity.PublicKey)));
        CryptographicOperations.ZeroMemory(curvePrivate);
        byte[] text = [1, 2, 3];
        var signature = XmppOmemoIdentity.Sign(identity, text);
        Check(XmppOmemoIdentity.Verify(Convert.FromBase64String(identity.PublicKey), text, signature));
        signature[0] ^= 1;
        Check(!XmppOmemoIdentity.Verify(Convert.FromBase64String(identity.PublicKey), text, signature));
        Reject<CryptographicException>(() => XmppOmemoIdentity.ToCurvePrivate(identity with { Algorithm = null }));
        Reject<CryptographicException>(() => XmppOmemoIdentity.ToCurvePublic(Convert.ToBase64String(new byte[32])));
        var device = XmppOmemoLocalDevice.Create(41);
        var bundle = device.ToBundle();
        var verified = XmppOmemoEd25519SignedPreKeyVerifier.Instance.Verify(new(XmppAddress.Parse("bob@example.test"),
            bundle.IdentityKey, bundle.SignedPreKeyId, bundle.SignedPreKeyPublic, bundle.SignedPreKeySignature));
        Check(verified.IsVerified && !verified.UsedAuditedVerifier);
    }

    public static void HandshakeProfile()
    {
        var alice = XmppOmemoLocalDevice.Create(41);
        var bob = XmppOmemoLocalDevice.Create(42);
        var request = new XmppOmemoX3DhInitiatorAgreementRequest(XmppAddress.Parse("a@example.test"), alice.IdentityKeyPair,
            XmppOmemoX3DhAgreement.GenerateEphemeralKeyPair(), XmppAddress.Parse("b@example.test"), bob.ToBundle(),
            RemoteOneTimePreKeyId: bob.OneTimePreKeyPairs[0].PreKeyId);
        var agreed = XmppOmemoX3DhAgreement.InitiatorAgree(request);
        var expected = Convert.FromBase64String(alice.IdentityKeyPair.PublicKey).Concat(Convert.FromBase64String(bob.IdentityKeyPair.PublicKey));
        Check(agreed.AssociatedData.Length == 64 && agreed.AssociatedData.SequenceEqual(expected));
        Reject<ArgumentException>(() => XmppOmemoX3Dh.CreateAssociatedData("AQID", "BAUG"));
        Reject<ArgumentException>(() => XmppOmemoX3DhAgreement.InitiatorAgree(request with {
            Parameters = new(XmppOmemoX3DhCurve.X25519, XmppOmemoX3DhHash.Sha256, "custom label") }));
        Check(XmppOmemoX3DhAgreement.InitiatorAgree(request with { LocalAccount = XmppAddress.Parse("different@example.test") })
            .AssociatedData.SequenceEqual(agreed.AssociatedData));
        var signature = Convert.FromBase64String(request.RemoteBundle.SignedPreKeySignature); signature[1] ^= 1;
        Reject<InvalidOperationException>(() => XmppOmemoX3DhAgreement.InitiatorAgree(request with {
            RemoteBundle = request.RemoteBundle with { SignedPreKeySignature = Convert.ToBase64String(signature) } }));
        Reject<InvalidOperationException>(() => XmppOmemoX3DhAgreement.InitiatorAgree(request with { RequireSignedPreKeyVerification = false }));
        Reject<InvalidOperationException>(() => XmppOmemoX3DhAgreement.InitiatorAgree(request with { RemoteBundle = request.RemoteBundle with { PreKeys = [] } }));
    }

    public static void MalformedWire()
    {
        var bob = XmppOmemoX3DhAgreement.GenerateSignedPreKeyPair();
        var state = XmppOmemoDoubleRatchet.CreateInitiatorState(RandomNumberGenerator.GetBytes(32), bob.PublicKey);
        var encrypted = XmppOmemoDoubleRatchet.Encrypt(state, new byte[48]);
        Reject<ArgumentException>(() => XmppOmemoDoubleRatchet.CreateKeyTransport(7, encrypted.Message, true));
        var key = XmppOmemoDoubleRatchet.CreateKeyTransport(7, encrypted.Message);
        Check(Convert.FromBase64String(key.CipherText)[0] != (byte)'{');
        Check(XmppOmemoDoubleRatchet.TryParseKeyTransport(key, out var parsed) && parsed == encrypted.Message);
        foreach (var bytes in new[] { new byte[] { 0x0a, 0 }, new byte[] { 0 }, new byte[] { 0x08, 0xff },
                 new byte[] { 0x08, 0xff, 0xff, 0xff, 0xff, 0x1f } })
            Check(!XmppOmemoDoubleRatchet.TryParseKeyTransport(key with { CipherText = Convert.ToBase64String(bytes) }, out _));
        Reject<FormatException>(() => XmppOmemoProtobuf.DecodeAuthenticatedMessage([0x08, 1, 0x12, 0]));
        Reject<FormatException>(() => XmppOmemoProtobuf.DecodeMessage([8, 0, 8, 1]));
    }

    public static void SessionAndSce() => SessionAndSceAsync().GetAwaiter().GetResult();
    private static async Task SessionAndSceAsync()
    {
        var a = XmppAddress.Parse("alice@example.test/a"); var b = XmppAddress.Parse("bob@example.test/b");
        var alice = XmppOmemoLocalDevice.Create(51); var bob = XmppOmemoLocalDevice.Create(52);
        var ad = new XmppOmemoLocalDeviceStore(); ad.AddOrUpdate(alice);
        var bd = new XmppOmemoLocalDeviceStore(); bd.AddOrUpdate(bob);
        var at = new XmppOmemoTrustStore(); var bt = new XmppOmemoTrustStore();
        var astore = new XmppOmemoInMemorySessionStore(); var bstore = new XmppOmemoInMemorySessionStore();
        var ae = new XmppOmemoAuditSessionBackend(ad, at, astore); var be = new XmppOmemoAuditSessionBackend(bd, bt, bstore);
        var ap = new XmppOmemoMessageProtector(ae); var bp = new XmppOmemoMessageProtector(be);
        var setup = new XmppOmemoSessionSetupRequest(a, 51, b, 52, bob.ToBundle(), XmppOmemoTrustState.Trusted);
        await RejectAsync(() => ae.EnsureSessionAsync(setup));
        at.SetTrust(b, 52, XmppOmemoTrust.ComputeFingerprintFromBase64(bob.IdentityKeyPair.PublicKey), XmppOmemoTrustState.Trusted);
        bt.SetTrust(a, 51, XmppOmemoTrust.ComputeFingerprintFromBase64(alice.IdentityKeyPair.PublicKey), XmppOmemoTrustState.Trusted);
        await ae.EnsureSessionAsync(setup);
        var body = new XElement(XName.Get("body", "jabber:client"), "not outside the envelope 😀");
        var first = await ap.EncryptAsync(a, 51, b, 52, [body]); first.SetAttributeValue("from", a.Full);
        Check(!first.ToString().Contains(body.Value));
        var tampered = new XElement(first);
        var key = tampered.Descendants(XName.Get("key", XmppOmemo.NamespaceName)).Single();
        var kex = XmppOmemoProtobuf.DecodeKeyExchange(Convert.FromBase64String(key.Value));
        var authenticated = XmppOmemoProtobuf.DecodeAuthenticatedMessage(kex.Message); authenticated.Mac[0] ^= 1;
        key.Value = Convert.ToBase64String(XmppOmemoProtobuf.EncodeKeyExchange(kex with {
            Message = XmppOmemoProtobuf.EncodeAuthenticatedMessage(authenticated) }));
        await RejectAsync(() => bp.DecryptAsync(b, 52, tampered));
        Check(bd.GetDevice(52).OneTimePreKeyPairs.Count == 100);
        Check(await bstore.LoadAsync(new(b, 52, a, 51)) is null);
        var injected = new XElement(first); injected.Add(new XElement(body.Name, "unprotected server injection"));
        var received = await bp.DecryptAsync(b, 52, injected);
        Check(received.Count == 1 && received[0].Value == body.Value);
        Check(bd.GetDevice(52).OneTimePreKeyPairs.Count == 99);
        await RejectAsync(() => bp.DecryptAsync(b, 52, first));
        var reply = await bp.EncryptAsync(b, 52, a, 51, [body]); reply.SetAttributeValue("from", b.Full);
        Check((await ap.DecryptAsync(a, 51, reply))[0].Value == body.Value);
        var afterAck = await ap.EncryptAsync(a, 51, b, 52, [body]); afterAck.SetAttributeValue("from", a.Full);
        Check(afterAck.Descendants(XName.Get("key", XmppOmemo.NamespaceName)).Single().Attribute("kex")?.Value != "true");
        var duplicate = new XElement(afterAck); duplicate.Add(new XElement(afterAck.Element(XName.Get("encrypted", XmppOmemo.NamespaceName))!));
        await RejectAsync(() => bp.DecryptAsync(b, 52, duplicate));
        Check((await bp.DecryptAsync(b, 52, afterAck))[0].Value == body.Value);
        Reject<InvalidOperationException>(() => XmppOmemoProductionGuard.RequireProductionBackend(ae));
    }
}
