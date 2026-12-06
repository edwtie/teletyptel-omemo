using Tiedragon.XmppMessenger.Core.Xmpp;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;

// OMEMO-tests, overgezet uit het hoofdproject (Tiedragon.XmppMessenger.Tests).
// Dekt wire-format, payload-crypto, Double Ratchet, X3DH, trust, sessie-opslag
// en de sleutelkluizen. Known-answer-vectoren staan in docs/OMEMO_NAAR_PRODUCTIE.md.

var tests = new (string Name, Action Test)[]
{
    ("OMEMO audit: Ed25519 signatures and validated curve conversion", AuditReadinessTests.IdentityAndSignatures),
    ("OMEMO audit: exact AD, mandatory signatures and prekeys", AuditReadinessTests.HandshakeProfile),
    ("OMEMO audit: protobuf transport and malformed wire rejection", AuditReadinessTests.MalformedWire),
    ("OMEMO audit: authenticated sessions, SCE, replay, prekey consumption and guard", AuditReadinessTests.SessionAndSce),
    ("XMPP OMEMO serializes encrypted message and parses devices", XmppOmemoSerializesEncryptedMessageAndParsesDevices),
    ("XMPP OMEMO parses bundle and current wire message", XmppOmemoParsesBundleAndCurrentWireMessage),
    ("XMPP OMEMO encrypts and decrypts payload", XmppOmemoEncryptsAndDecryptsPayload),
    ("XMPP OMEMO payload matches Python interop vector", XmppOmemoPayloadMatchesPythonVector),
    ("XMPP OMEMO protobuf matches reference vectors", XmppOmemoProtobufMatchesReferenceVectors),
    ("XMPP OMEMO ratchet message matches reference vector", XmppOmemoRatchetMessageMatchesReferenceVector),
    ("XMPP OMEMO trust store tracks fingerprints", XmppOmemoTrustStoreTracksFingerprints),
    ("XMPP OMEMO session store keeps opaque ratchet state", XmppOmemoSessionStoreKeepsOpaqueRatchetState),
    ("XMPP OMEMO local device publishes bundle and consumes prekeys", XmppOmemoLocalDevicePublishesBundleAndConsumesPreKeys),
    ("XMPP OMEMO encrypted local device file protects private keys", XmppOmemoEncryptedLocalDeviceFileProtectsPrivateKeys),
    ("XMPP OMEMO Windows secret vault protects key-store passphrase", XmppOmemoWindowsSecretVaultProtectsKeyStorePassphrase),
    ("XMPP OMEMO Linux Secret Service vault keeps secrets out of arguments", XmppOmemoLinuxSecretServiceVaultKeepsSecretsOutOfArguments),
    ("XMPP OMEMO secret vault factory selects native provider", XmppOmemoSecretVaultFactorySelectsNativeProvider),
    ("XMPP OMEMO requires production session backend", XmppOmemoRequiresProductionSessionBackend),
    ("XMPP OMEMO X3DH validates keys and derives secret", XmppOmemoX3DhValidatesKeysAndDerivesSecret),
    ("XMPP OMEMO X3DH agreement matches initiator and responder", XmppOmemoX3DhAgreementMatchesInitiatorAndResponder),
    ("XMPP OMEMO X3DH gates signed pre-key verification", XmppOmemoX3DhGatesSignedPreKeyVerification),
    ("XMPP OMEMO Double Ratchet encrypts bidirectional messages", XmppOmemoDoubleRatchetEncryptsBidirectionalMessages),
    ("XMPP OMEMO Double Ratchet handles skipped message keys", XmppOmemoDoubleRatchetHandlesSkippedMessageKeys),
    ("XMPP OMEMO Double Ratchet exports opaque session state", XmppOmemoDoubleRatchetExportsOpaqueSessionState),
};

var failed = 0;
foreach (var test in tests)
{
    try
    {
        test.Test();
        Console.WriteLine($"PASS {test.Name}");
    }
    catch (Exception ex)
    {
        failed++;
        Console.WriteLine($"FAIL {test.Name}: {ex.Message}");
    }
}

if (failed != 0)
{
    Environment.ExitCode = 1;
    Console.WriteLine($"{failed} test(s) failed.");
    return;
}

Console.WriteLine("All OMEMO tests passed.");


// ===== OMEMO-testmethodes (overgezet) =====
static void XmppOmemoSerializesEncryptedMessageAndParsesDevices()
{
    var recipient = XmppAddress.Parse("anna@example.org/phone");
    var message = XmppOmemo.CreateEncryptedMessage(
        recipient,
        123,
        [new XmppOmemoKeyTransport(456, "cipher", IsPreKey: true, RecipientJid: XmppAddress.Parse("anna@example.org"))],
        "payload",
        "omemo-1");
    var xml = message.ToString(SaveOptions.DisableFormatting);

    True(xml.Contains("urn:xmpp:omemo:2", StringComparison.Ordinal));
    True(xml.Contains("sid=\"123\"", StringComparison.Ordinal));
    True(xml.Contains("keys jid=\"anna@example.org\"", StringComparison.Ordinal));
    True(xml.Contains("rid=\"456\"", StringComparison.Ordinal));
    True(xml.Contains("kex=\"true\"", StringComparison.Ordinal));

    True(XmppOmemo.TryParseEncryptedMessage(message, out var encrypted));
    Equal((uint)123, encrypted!.SenderDeviceId);
    Equal((uint)456, encrypted.Keys[0].RecipientDeviceId);
    True(encrypted.Keys[0].IsPreKey);
    Equal("anna@example.org", encrypted.Keys[0].RecipientJid!.Bare);
    Equal("payload", encrypted.Payload);

    var bundleRequest = XmppOmemo.CreateBundleRequest("bundle-1", recipient, 456);
    var bundleRequestXml = bundleRequest.ToXml().ToString(SaveOptions.DisableFormatting);
    True(bundleRequestXml.Contains("node=\"urn:xmpp:omemo:2:bundles\"", StringComparison.Ordinal));
    True(bundleRequestXml.Contains("item id=\"456\"", StringComparison.Ordinal));

    True(XmppIq.TryParse("""
        <iq xmlns="jabber:client" type="result" id="devices-1">
          <pubsub xmlns="http://jabber.org/protocol/pubsub">
            <items node="urn:xmpp:omemo:2:devices">
              <item id="current">
                <devices xmlns="urn:xmpp:omemo:2">
                  <device id="123"/>
                  <device id="456"/>
                </devices>
              </item>
            </items>
          </pubsub>
        </iq>
        """, out var devicesIq));
    True(XmppOmemo.TryParseDeviceList(devicesIq!, out var devices));
    Equal(2, devices.Count);
    Equal((uint)123, devices[0]);
    Equal((uint)456, devices[1]);
}

static void XmppOmemoParsesBundleAndCurrentWireMessage()
{
    var bundle = new XmppOmemoBundle(
        SignedPreKeyPublic: Convert.ToBase64String([1, 2, 3, 4]),
        SignedPreKeyId: 77,
        SignedPreKeySignature: Convert.ToBase64String([5, 6, 7, 8]),
        IdentityKey: Convert.ToBase64String([9, 10, 11, 12]),
        PreKeys:
        [
            new XmppOmemoPreKey(10, Convert.ToBase64String([13, 14, 15, 16])),
            new XmppOmemoPreKey(11, Convert.ToBase64String([17, 18, 19, 20]))
        ]);
    var publish = XmppOmemo.CreateBundlePublish("bundle-publish-1", 456, bundle);
    var publishXml = publish.ToXml().ToString(SaveOptions.DisableFormatting);

    True(publishXml.Contains("node=\"urn:xmpp:omemo:2:bundles\"", StringComparison.Ordinal));
    True(publishXml.Contains("item id=\"456\"", StringComparison.Ordinal));
    True(publishXml.Contains("id=\"77\"", StringComparison.Ordinal));

    True(XmppIq.TryParse("""
        <iq xmlns="jabber:client" type="result" id="bundle-1">
          <pubsub xmlns="http://jabber.org/protocol/pubsub">
            <items node="urn:xmpp:omemo:2:bundles">
              <item id="456">
                <bundle xmlns="urn:xmpp:omemo:2">
                  <spk id="77">AQIDBA==</spk>
                  <spks>BQYHCA==</spks>
                  <ik>CQoLDA==</ik>
                  <prekeys>
                    <pk id="10">DQ4PEA==</pk>
                    <pk id="11">ERITFA==</pk>
                  </prekeys>
                </bundle>
              </item>
            </items>
          </pubsub>
        </iq>
        """, out var bundleIq));
    True(XmppOmemo.TryParseBundle(bundleIq!, out var parsedBundle));
    Equal((uint)77, parsedBundle!.SignedPreKeyId);
    Equal("CQoLDA==", parsedBundle.IdentityKey);
    Equal(2, parsedBundle.PreKeys.Count);
    Equal((uint)11, parsedBundle.PreKeys[1].Id);

    var currentMessage = XElement.Parse("""
        <message xmlns="jabber:client" from="anna@example.org/phone" to="edward@example.org/web" id="omemo-current-1" type="chat">
          <encrypted xmlns="urn:xmpp:omemo:2">
            <header sid="123">
              <keys jid="edward@example.org">
                <key rid="456" kex="true">BASE64-RATCHET-KEY-FOR-WEB</key>
                <key rid="789">BASE64-RATCHET-KEY-FOR-PHONE</key>
              </keys>
            </header>
            <payload>BASE64-AEAD-PAYLOAD</payload>
          </encrypted>
        </message>
        """);
    True(XmppOmemo.TryParseEncryptedMessage(currentMessage, out var encrypted));
    Equal((uint)123, encrypted!.SenderDeviceId);
    Equal(2, encrypted.Keys.Count);
    Equal("edward@example.org", encrypted.Keys[0].RecipientJid!.Bare);
    True(encrypted.Keys[0].IsPreKey);
    False(encrypted.Keys[1].IsPreKey);
    Equal("BASE64-AEAD-PAYLOAD", encrypted.Payload);
}

static void XmppOmemoEncryptsAndDecryptsPayload()
{
    byte[] key =
    [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    ];
    var cipher = XmppOmemoPayloadCrypto.Encrypt(
        Encoding.UTF8.GetBytes("geheim bericht"),
        key);

    True(XmppOmemo.IsValidBase64(cipher.Payload));
    True(XmppOmemo.IsValidBase64(cipher.PayloadSecret));
    False(cipher.Payload.Contains("geheim", StringComparison.Ordinal));
    // Payload secret = 32-byte content key followed by the 16-byte HMAC (OMEMO 2).
    True(Convert.FromBase64String(cipher.PayloadSecret).Length == XmppOmemoPayloadCrypto.PayloadSecretSize);

    var decrypted = XmppOmemoPayloadCrypto.DecryptToString(cipher);
    Equal("geheim bericht", decrypted);

    // A tampered ciphertext must fail the HMAC check instead of decrypting.
    var tampered = Convert.FromBase64String(cipher.Payload);
    tampered[0] ^= 0xff;
    Throws<CryptographicException>(() => XmppOmemoPayloadCrypto.Decrypt(
        tampered,
        Convert.FromBase64String(cipher.PayloadSecret)));
}

static void XmppOmemoPayloadMatchesPythonVector()
{
    // Known-answer vector from tools/omemo-payload-interop.py (selftest), an
    // independent Python implementation of OMEMO 2 payload crypto (XEP-0384 §4.4).
    // The IV is derived from the key, so encryption is deterministic: the C# output
    // must byte-match the Python reference for the same key and plaintext.
    byte[] key =
    [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    ];
    const string pythonPayload = "OaMhrzeqZpTkLG4568Vvzg==";
    const string pythonSecret = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9ncBHFthyZq4VUeOT8P/Er";

    var cipher = XmppOmemoPayloadCrypto.Encrypt(Encoding.UTF8.GetBytes("geheim bericht"), key);
    Equal(pythonPayload, cipher.Payload);
    Equal(pythonSecret, cipher.PayloadSecret);

    // C# must also decrypt the Python-produced vector back to the plaintext.
    var decrypted = XmppOmemoPayloadCrypto.DecryptToString(
        new XmppOmemoPayloadCipher(pythonPayload, pythonSecret));
    Equal("geheim bericht", decrypted);
}

static void XmppOmemoProtobufMatchesReferenceVectors()
{
    // Reference vectors produced by the canonical twomemo library (twomemo_pb2),
    // see tools/omemo-twomemo-oracle.py. Our hand-rolled proto2 codec must match
    // byte-for-byte, and decode must round-trip.
    var dhPub = Enumerable.Range(0, 32).Select(value => (byte)value).ToArray();
    var ciphertext = Encoding.UTF8.GetBytes("geheim bericht");

    var messageWire = XmppOmemoProtobuf.EncodeMessage(new XmppOmemoProtoMessage(5, 3, dhPub, ciphertext));
    Equal(
        "CAUQAxogAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8iDmdlaGVpbSBiZXJpY2h0",
        Convert.ToBase64String(messageWire));
    var decodedMessage = XmppOmemoProtobuf.DecodeMessage(messageWire);
    True(decodedMessage.N == 5 && decodedMessage.Pn == 3);
    Equal("geheim bericht", Encoding.UTF8.GetString(decodedMessage.Ciphertext!));
    Equal(Convert.ToBase64String(dhPub), Convert.ToBase64String(decodedMessage.DhPub));

    var mac = Enumerable.Range(0xA0, 16).Select(value => (byte)value).ToArray();
    var authWire = XmppOmemoProtobuf.EncodeAuthenticatedMessage(
        new XmppOmemoProtoAuthenticatedMessage(mac, messageWire));
    Equal(
        "ChCgoaKjpKWmp6ipqqusra6vEjYIBRADGiAAAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyIOZ2VoZWltIGJlcmljaHQ=",
        Convert.ToBase64String(authWire));

    var ik = Enumerable.Range(0x40, 32).Select(value => (byte)value).ToArray();
    var ek = Enumerable.Range(0x60, 32).Select(value => (byte)value).ToArray();
    var kexWire = XmppOmemoProtobuf.EncodeKeyExchange(
        new XmppOmemoProtoKeyExchange(7, 9, ik, ek, authWire));
    Equal(
        "CAcQCRogQEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8iIGBhYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ent8fX5/KkoKEKChoqOkpaanqKmqq6ytrq8SNggFEAMaIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fIg5nZWhlaW0gYmVyaWNodA==",
        Convert.ToBase64String(kexWire));

    var decodedKex = XmppOmemoProtobuf.DecodeKeyExchange(kexWire);
    True(decodedKex.PreKeyId == 7 && decodedKex.SignedPreKeyId == 9);
    var decodedAuth = XmppOmemoProtobuf.DecodeAuthenticatedMessage(decodedKex.Message);
    Equal(Convert.ToBase64String(mac), Convert.ToBase64String(decodedAuth.Mac));
    Equal(Convert.ToBase64String(messageWire), Convert.ToBase64String(decodedAuth.Message));
}

static void XmppOmemoRatchetMessageMatchesReferenceVector()
{
    // Message-level known-answer vector from the canonical twomemo/doubleratchet
    // stack (see tools/omemo-twomemo-oracle.py): the OMEMO 2 message AEAD
    // (AES-256-CBC + HMAC-SHA-256 over AD || OMEMOMessage), wrapped as an
    // OMEMOAuthenticatedMessage. Deterministic, so C# must match byte-for-byte.
    var messageKey = Enumerable.Range(0, 32).Select(value => (byte)value).ToArray();
    var associatedData = Enumerable.Range(0x40, 0x40).Select(value => (byte)value).ToArray();
    var dhPub = Enumerable.Range(0x80, 32).Select(value => (byte)value).ToArray();

    var wire = XmppOmemoDoubleRatchet.EncryptMessageKeyAead(
        messageKey, 5, 3, dhPub, associatedData, Encoding.UTF8.GetBytes("geheim bericht"));
    Equal(
        "ChCehFfk6Chyem+Pdk6igZeMEjgIBRADGiCAgYKDhIWGh4iJiouMjY6PkJGSk5SVlpeYmZqbnJ2enyIQk4JnpP6xk6KwSdkKzBPtBw==",
        Convert.ToBase64String(wire));

    var plaintext = XmppOmemoDoubleRatchet.DecryptMessageKeyAead(messageKey, wire, associatedData);
    Equal("geheim bericht", Encoding.UTF8.GetString(plaintext));

    // Tampering the authentication tag must be rejected.
    var tampered = (byte[])wire.Clone();
    tampered[2] ^= 0xff;
    Throws<CryptographicException>(() =>
        XmppOmemoDoubleRatchet.DecryptMessageKeyAead(messageKey, tampered, associatedData));
}

static void XmppOmemoTrustStoreTracksFingerprints()
{
    var owner = XmppAddress.Parse("anna@example.org");
    var fingerprint = XmppOmemoTrust.ComputeFingerprintFromText("identity-key-material");
    True(fingerprint.Contains(' '));

    var store = new XmppOmemoTrustStore();
    Equal(XmppOmemoTrustState.Unknown, store.GetTrust(owner, 123, fingerprint));

    store.SetTrust(owner, 123, fingerprint, XmppOmemoTrustState.Trusted);
    Equal(XmppOmemoTrustState.Trusted, store.GetTrust(owner, 123, fingerprint));
    Equal(XmppOmemoTrustState.Unknown, store.GetTrust(owner, 123, fingerprint + " CHANGED"));

    store.SetTrust(owner, 123, fingerprint, XmppOmemoTrustState.Distrusted);
    Equal(XmppOmemoTrustState.Distrusted, store.GetTrust(owner, 123, fingerprint));
    Equal(1, store.List().Count);
}

static void XmppOmemoSessionStoreKeepsOpaqueRatchetState()
{
    RunXmppOmemoSessionStoreKeepsOpaqueRatchetStateAsync().GetAwaiter().GetResult();
}

static async Task RunXmppOmemoSessionStoreKeepsOpaqueRatchetStateAsync()
{
    var store = new XmppOmemoInMemorySessionStore();
    var key = new XmppOmemoSessionKey(
        XmppAddress.Parse("edward@example.org"),
        123,
        XmppAddress.Parse("tester@example.org"),
        456);
    byte[] state = [1, 2, 3, 4];

    await store.SaveAsync(new XmppOmemoStoredSession(
        key,
        "AABB CCDD",
        state,
        new DateTimeOffset(2026, 5, 28, 12, 0, 0, TimeSpan.Zero)));

    state[0] = 99;
    var loaded = await store.LoadAsync(key);
    True(loaded is not null);
    Equal(1, loaded!.OpaqueState[0]);
    Equal("AABB CCDD", loaded.RemoteIdentityFingerprint);

    loaded.OpaqueState[1] = 88;
    var loadedAgain = await store.LoadAsync(key);
    Equal(2, loadedAgain!.OpaqueState[1]);

    await store.SaveAsync(new XmppOmemoStoredSession(
        new XmppOmemoSessionKey(
            XmppAddress.Parse("edward@example.org"),
            123,
            XmppAddress.Parse("anna@example.org"),
            789),
        "1122 3344",
        [5, 6, 7, 8],
        new DateTimeOffset(2026, 5, 28, 12, 1, 0, TimeSpan.Zero)));

    var sessions = await store.ListAsync(XmppAddress.Parse("edward@example.org"), 123);
    Equal(2, sessions.Count);
    Equal("anna@example.org", sessions[0].Key.RemoteAccount.Bare);
    Equal("tester@example.org", sessions[1].Key.RemoteAccount.Bare);

    True(await store.DeleteAsync(key));
    False(await store.DeleteAsync(key));
    True(await store.LoadAsync(key) is null);
}

static void XmppOmemoLocalDevicePublishesBundleAndConsumesPreKeys()
{
    var store = new XmppOmemoLocalDeviceStore();
    var device = XmppOmemoLocalDevice.Create(
        deviceId: 42,

        signedPreKeyId: 77,
        firstOneTimePreKeyId: 1000,
        oneTimePreKeyCount: 3);

    store.AddOrUpdate(device);
    Equal(1, store.ListDeviceIds().Count);
    Equal((uint)42, store.ListDeviceIds()[0]);

    var publishRequests = store.CreatePublishRequests("local-omemo", 42);
    Equal(2, publishRequests.Count);
    var devicesXml = publishRequests[0].ToXml().ToString(SaveOptions.DisableFormatting);
    True(devicesXml.Contains("node=\"urn:xmpp:omemo:2:devices\"", StringComparison.Ordinal));
    True(devicesXml.Contains("device id=\"42\"", StringComparison.Ordinal));

    var bundleXml = publishRequests[1].ToXml().ToString(SaveOptions.DisableFormatting);
    True(bundleXml.Contains("node=\"urn:xmpp:omemo:2:bundles\"", StringComparison.Ordinal));
    True(bundleXml.Contains("item id=\"42\"", StringComparison.Ordinal));
    True(bundleXml.Contains("id=\"77\"", StringComparison.Ordinal));
    True(XmppOmemoBundle.TryParse(
        publishRequests[1].Payload!.Descendants(XName.Get("bundle", XmppOmemo.NamespaceName)).Single(),
        out var parsedBundle));
    Equal((uint)77, parsedBundle!.SignedPreKeyId);
    Equal(3, parsedBundle.PreKeys.Count);

    var limitedBundle = store.GetDevice(42).ToBundle(maxOneTimePreKeys: 2);
    Equal(2, limitedBundle.PreKeys.Count);
    Equal((uint)1000, limitedBundle.PreKeys[0].Id);
    Equal((uint)1001, limitedBundle.PreKeys[1].Id);

    var consumed = store.ConsumeOneTimePreKey(42, 1001);
    Equal((uint)1001, consumed.PreKeyId!.Value);
    var afterConsume = store.GetDevice(42).ToBundle();
    Equal(2, afterConsume.PreKeys.Count);
    False(afterConsume.PreKeys.Any(preKey => preKey.Id == 1001));

    store.ReplenishOneTimePreKeys(42, firstPreKeyId: 2000, count: 2);
    var replenished = store.GetDevice(42).ToBundle();
    Equal(4, replenished.PreKeys.Count);
    True(replenished.PreKeys.Any(preKey => preKey.Id == 2000));
    True(replenished.PreKeys.Any(preKey => preKey.Id == 2001));

    var missing = Throws<KeyNotFoundException>(() => store.ConsumeOneTimePreKey(42, 1001));
    True(missing.Message.Contains("one-time pre-key 1001", StringComparison.Ordinal));

    var duplicate = Throws<InvalidOperationException>(() => store.ReplenishOneTimePreKeys(42, firstPreKeyId: 2000, count: 1));
    True(duplicate.Message.Contains("Duplicate OMEMO one-time pre-key id 2000", StringComparison.Ordinal));
}

static void XmppOmemoEncryptedLocalDeviceFileProtectsPrivateKeys()
{
    RunXmppOmemoEncryptedLocalDeviceFileProtectsPrivateKeysAsync().GetAwaiter().GetResult();
}

static async Task RunXmppOmemoEncryptedLocalDeviceFileProtectsPrivateKeysAsync()
{
    var path = Path.Combine(
        Path.GetTempPath(),
        "tiedragon-omemo-local-device-" + Guid.NewGuid().ToString("N") + ".json");
    try
    {
        var store = new XmppOmemoLocalDeviceStore();
        var device = XmppOmemoLocalDevice.Create(
            deviceId: 77,

            signedPreKeyId: 55,
            firstOneTimePreKeyId: 900,
            oneTimePreKeyCount: 2);
        store.AddOrUpdate(device);

        await XmppOmemoEncryptedLocalDeviceFile.SaveAsync(
            path,
            store,
            "correct horse battery staple",
            iterations: 100_000);

        var encryptedJson = await File.ReadAllTextAsync(path);
        True(encryptedJson.Contains("pbkdf2-sha256", StringComparison.Ordinal));
        False(encryptedJson.Contains(device.IdentityKeyPair.PrivateKey, StringComparison.Ordinal));
        False(encryptedJson.Contains(device.SignedPreKeyPair.PrivateKey, StringComparison.Ordinal));
        False(encryptedJson.Contains(device.OneTimePreKeyPairs[0].PrivateKey, StringComparison.Ordinal));
        False(encryptedJson.Contains(device.SignedPreKeySignature, StringComparison.Ordinal));

        var loaded = await XmppOmemoEncryptedLocalDeviceFile.LoadAsync(path, "correct horse battery staple");
        var loadedDevice = loaded.GetDevice(77);
        Equal(device.IdentityKeyPair.PublicKey, loadedDevice.IdentityKeyPair.PublicKey);
        Equal(device.IdentityKeyPair.PrivateKey, loadedDevice.IdentityKeyPair.PrivateKey);
        Equal(device.SignedPreKeyPair.PrivateKey, loadedDevice.SignedPreKeyPair.PrivateKey);
        Equal((uint)900, loadedDevice.OneTimePreKeyPairs[0].PreKeyId!.Value);
        Equal(device.OneTimePreKeyPairs[0].PrivateKey, loadedDevice.OneTimePreKeyPairs[0].PrivateKey);

        var wrongPassphrase = Throws<CryptographicException>(() =>
            XmppOmemoEncryptedLocalDeviceFile.LoadAsync(path, "wrong horse battery staple").GetAwaiter().GetResult());
        True(!string.IsNullOrWhiteSpace(wrongPassphrase.Message));

        var shortPassphrase = Throws<ArgumentException>(() =>
            XmppOmemoEncryptedLocalDeviceFile.SaveAsync(path, store, "short").GetAwaiter().GetResult());
        True(shortPassphrase.Message.Contains("passphrase", StringComparison.OrdinalIgnoreCase));
    }
    finally
    {
        if (File.Exists(path))
        {
            File.Delete(path);
        }

        if (File.Exists(path + ".tmp"))
        {
            File.Delete(path + ".tmp");
        }
    }
}

static void XmppOmemoWindowsSecretVaultProtectsKeyStorePassphrase()
{
    RunXmppOmemoWindowsSecretVaultProtectsKeyStorePassphraseAsync().GetAwaiter().GetResult();
}

static async Task RunXmppOmemoWindowsSecretVaultProtectsKeyStorePassphraseAsync()
{
    var directory = Path.Combine(
        Path.GetTempPath(),
        "tiedragon-omemo-vault-" + Guid.NewGuid().ToString("N"));
    try
    {
        var vault = new XmppOmemoWindowsDpapiSecretVault(directory);
        if (!vault.IsAvailable)
        {
            var platform = Throws<PlatformNotSupportedException>(() =>
                vault.SaveSecretAsync("omemo/account", "correct horse battery staple").GetAwaiter().GetResult());
            True(platform.Message.Contains("Windows DPAPI", StringComparison.Ordinal));
            return;
        }

        const string passphrase = "correct horse battery staple";
        await vault.SaveSecretAsync("omemo/account", passphrase);
        var files = Directory.GetFiles(directory, "*.json");
        Equal(1, files.Length);

        var vaultJson = await File.ReadAllTextAsync(files[0]);
        True(vaultJson.Contains(XmppOmemoWindowsDpapiSecretVault.ProviderName, StringComparison.Ordinal));
        False(vaultJson.Contains(passphrase, StringComparison.Ordinal));
        False(vaultJson.Contains("omemo/account", StringComparison.Ordinal));

        Equal(passphrase, await vault.LoadSecretAsync("omemo/account"));
        True(await vault.LoadSecretAsync("omemo/other") is null);

        var store = new XmppOmemoLocalDeviceStore();
        var device = XmppOmemoLocalDevice.Create(
            deviceId: 88,

            oneTimePreKeyCount: 1);
        store.AddOrUpdate(device);

        var devicePath = Path.Combine(directory, "devices.json");
        await XmppOmemoEncryptedLocalDeviceFile.SaveWithVaultAsync(
            devicePath,
            store,
            vault,
            "omemo/device-file",
            passphrase,
            iterations: 100_000);
        var loadedStore = await XmppOmemoEncryptedLocalDeviceFile.LoadWithVaultAsync(
            devicePath,
            vault,
            "omemo/device-file");
        Equal(device.IdentityKeyPair.PrivateKey, loadedStore.GetDevice(88).IdentityKeyPair.PrivateKey);

        True(await vault.DeleteSecretAsync("omemo/device-file"));
        var missing = Throws<InvalidOperationException>(() =>
            XmppOmemoEncryptedLocalDeviceFile.LoadWithVaultAsync(devicePath, vault, "omemo/device-file").GetAwaiter().GetResult());
        True(missing.Message.Contains("passphrase", StringComparison.OrdinalIgnoreCase));

        True(await vault.DeleteSecretAsync("omemo/account"));
        False(await vault.DeleteSecretAsync("omemo/account"));
    }
    finally
    {
        if (Directory.Exists(directory))
        {
            Directory.Delete(directory, recursive: true);
        }
    }
}

static void XmppOmemoLinuxSecretServiceVaultKeepsSecretsOutOfArguments()
{
    RunXmppOmemoLinuxSecretServiceVaultKeepsSecretsOutOfArgumentsAsync().GetAwaiter().GetResult();
}

static async Task RunXmppOmemoLinuxSecretServiceVaultKeepsSecretsOutOfArgumentsAsync()
{
    var runner = new RecordingSecretCommandRunner();
    var vault = new XmppOmemoLinuxSecretServiceVault(runner, requireLinux: false);
    const string secret = "correct horse battery staple";

    await vault.SaveSecretAsync("omemo/account", secret);
    Equal("secret-tool", runner.Calls[0].FileName);
    Equal("store", runner.Calls[0].Arguments[0]);
    True(runner.Calls[0].Arguments.Contains("--label"));
    True(runner.Calls[0].Arguments.Contains("Tiedragon OMEMO key-store passphrase"));
    True(runner.Calls[0].Arguments.Contains("application"));
    True(runner.Calls[0].Arguments.Contains("tiedragon-xmpp-messenger"));
    True(runner.Calls[0].Arguments.Contains("purpose"));
    True(runner.Calls[0].Arguments.Contains("omemo-key-store"));
    True(runner.Calls[0].Arguments.Contains("name"));
    True(runner.Calls[0].Arguments.Contains("omemo/account"));
    Equal(secret, runner.Calls[0].StandardInput);
    False(runner.Calls[0].Arguments.Contains(secret));

    runner.NextResult = new XmppOmemoSecretCommandResult(0, secret + Environment.NewLine, string.Empty);
    Equal(secret, await vault.LoadSecretAsync("omemo/account"));
    Equal("lookup", runner.Calls[1].Arguments[0]);
    True(runner.Calls[1].StandardInput is null);

    runner.NextResult = new XmppOmemoSecretCommandResult(1, string.Empty, "not found");
    True(await vault.LoadSecretAsync("omemo/missing") is null);

    runner.NextResult = new XmppOmemoSecretCommandResult(0, string.Empty, string.Empty);
    True(await vault.DeleteSecretAsync("omemo/account"));
    Equal("clear", runner.Calls[3].Arguments[0]);

    var unavailable = new XmppOmemoLinuxSecretServiceVault(
        new RecordingSecretCommandRunner(isAvailable: false),
        requireLinux: false);
    var missingCommand = Throws<PlatformNotSupportedException>(() =>
        unavailable.SaveSecretAsync("omemo/account", secret).GetAwaiter().GetResult());
    True(missingCommand.Message.Contains("secret-tool", StringComparison.Ordinal));
}

static void XmppOmemoSecretVaultFactorySelectsNativeProvider()
{
    var vault = XmppOmemoSecretVaultFactory.CreateDefault(Path.GetTempPath());
    True(vault is XmppOmemoWindowsDpapiSecretVault
        || vault is XmppOmemoLinuxSecretServiceVault
        || vault is XmppOmemoMacOSKeychainSecretVault
        || vault is XmppOmemoUnavailableSecretVault);

    if (OperatingSystem.IsWindows())
    {
        True(vault is XmppOmemoWindowsDpapiSecretVault);
    }
}

static void XmppOmemoRequiresProductionSessionBackend()
{
    var unavailable = XmppOmemoUnavailableSessionBackend.Instance;
    Equal("unavailable", unavailable.Name);
    False(unavailable.IsProductionReady);

    var guardException = Throws<InvalidOperationException>(
        () => XmppOmemoProductionGuard.RequireProductionBackend(unavailable));
    True(guardException.Message.Contains("production OMEMO session backend", StringComparison.Ordinal));

    var backendException = Throws<NotSupportedException>(
        () => unavailable.EnsureSessionAsync(CreateOmemoSessionSetupRequest()).GetAwaiter().GetResult());
    True(backendException.Message.Contains("X3DH", StringComparison.Ordinal));

    var production = new FakeProductionOmemoBackend();
    XmppOmemoProductionGuard.RequireProductionBackend(production);

    var setup = production.EnsureSessionAsync(CreateOmemoSessionSetupRequest()).GetAwaiter().GetResult();
    Equal(XmppOmemoTrust.ComputeFingerprintFromBase64("CQoLDA=="), setup.RemoteIdentityFingerprint);
    True(setup.UsedPreKey);

    var payloadSecret = Enumerable.Range(0, XmppOmemoPayloadCrypto.PayloadSecretSize)
        .Select(value => (byte)value)
        .ToArray();
    var encrypted = production.EncryptPayloadSecretAsync(new XmppOmemoRatchetEncryptRequest(
        XmppAddress.Parse("edward@example.org"),
        123,
        XmppAddress.Parse("anna@example.org"),
        456,
        payloadSecret)).GetAwaiter().GetResult();
    Equal((uint)456, encrypted.KeyTransport.RecipientDeviceId);
    True(encrypted.KeyTransport.IsPreKey);
    True(XmppOmemo.IsValidBase64(encrypted.KeyTransport.CipherText));

    var decrypted = production.DecryptPayloadSecretAsync(new XmppOmemoRatchetDecryptRequest(
        XmppAddress.Parse("edward@example.org"),
        123,
        XmppAddress.Parse("anna@example.org"),
        456,
        encrypted.KeyTransport)).GetAwaiter().GetResult();
    Equal(Convert.ToBase64String(payloadSecret), Convert.ToBase64String(decrypted.PayloadSecret));
}

static void XmppOmemoX3DhValidatesKeysAndDerivesSecret()
{
    var plan = XmppOmemoX3Dh.CreateDhPlan(useOneTimePreKey: true);
    Equal(4, plan.Count);
    Equal("DH4", plan[3].Name);
    Equal("OPK_B", plan[3].BobKey);

    var noOneTimePreKeyPlan = XmppOmemoX3Dh.CreateDhPlan(useOneTimePreKey: false);
    Equal(3, noOneTimePreKeyPlan.Count);

    var bundle = new XmppOmemoBundle(
        SignedPreKeyPublic: "AQIDBA==",
        SignedPreKeyId: 77,
        SignedPreKeySignature: "BQYHCA==",
        IdentityKey: "CQoLDA==",
        PreKeys:
        [
            new XmppOmemoPreKey(10, "DQ4PEA=="),
            new XmppOmemoPreKey(11, "ERITFA==")
        ]);
    var validation = XmppOmemoX3Dh.ValidateBundle(bundle);
    True(validation.IsUsable);
    True(validation.HasOneTimePreKeys);
    Equal(0, validation.Issues.Count);

    var invalidValidation = XmppOmemoX3Dh.ValidateBundle(bundle with
    {
        IdentityKey = "not-base64",
        PreKeys = [new XmppOmemoPreKey(10, "AQID"), new XmppOmemoPreKey(10, "also-not-base64")]
    });
    False(invalidValidation.IsUsable);
    True(invalidValidation.Issues.Any(issue => issue.Contains("identityKey", StringComparison.Ordinal)));
    True(invalidValidation.Issues.Any(issue => issue.Contains("duplicate preKeyId 10", StringComparison.Ordinal)));

    var associatedData = XmppOmemoX3Dh.CreateAssociatedData(
        Convert.ToBase64String(Enumerable.Repeat((byte)1, 32).ToArray()),
        Convert.ToBase64String(Enumerable.Repeat((byte)2, 32).ToArray()));
    Equal(64, associatedData.Length);
    True(associatedData.Take(32).All(b => b == 1) && associatedData.Skip(32).All(b => b == 2));

    byte[] dh1 = [0x10, 0x11, 0x12, 0x13];
    byte[] dh2 = [0x20, 0x21, 0x22, 0x23];
    byte[] dh3 = [0x30, 0x31, 0x32, 0x33];
    byte[] dh4 = [0x40, 0x41, 0x42, 0x43];
    var threeDhSecret = XmppOmemoX3Dh.DeriveSharedSecret([dh1, dh2, dh3]);
    var fourDhSecret = XmppOmemoX3Dh.DeriveSharedSecret([dh1, dh2, dh3, dh4]);
    Equal(32, threeDhSecret.Length);
    Equal(32, fourDhSecret.Length);
    False(Convert.ToBase64String(threeDhSecret) == Convert.ToBase64String(fourDhSecret));
    Equal(Convert.ToBase64String(fourDhSecret), Convert.ToBase64String(XmppOmemoX3Dh.DeriveSharedSecret([dh1, dh2, dh3, dh4])));

    var x448Secret = XmppOmemoX3Dh.DeriveSharedSecret(
        [dh1, dh2, dh3, dh4],
        new XmppOmemoX3DhParameters(XmppOmemoX3DhCurve.X448, XmppOmemoX3DhHash.Sha512, "Tiedragon Teletyptel OMEMO X448 test"));
    Equal(32, x448Secret.Length);
    False(Convert.ToBase64String(fourDhSecret) == Convert.ToBase64String(x448Secret));
}

static void XmppOmemoX3DhAgreementMatchesInitiatorAndResponder()
{
    var aliceIdentity = XmppOmemoX3DhAgreement.GenerateIdentityKeyPair();
    var aliceEphemeral = XmppOmemoX3DhAgreement.GenerateEphemeralKeyPair();
    var bobIdentity = XmppOmemoX3DhAgreement.GenerateIdentityKeyPair();
    var bobSignedPreKey = XmppOmemoX3DhAgreement.GenerateSignedPreKeyPair();
    var bobOneTimePreKey = XmppOmemoX3DhAgreement.GenerateOneTimePreKeyPair(7001);

    var bobBundle = new XmppOmemoBundle(
        bobSignedPreKey.PublicKey,
        SignedPreKeyId: 77,
        SignedPreKeySignature: Convert.ToBase64String(XmppOmemoIdentity.Sign(bobIdentity, Convert.FromBase64String(bobSignedPreKey.PublicKey))),
        bobIdentity.PublicKey,
        [new XmppOmemoPreKey(7001, bobOneTimePreKey.PublicKey)]);

    var aliceAgreement = XmppOmemoX3DhAgreement.InitiatorAgree(new XmppOmemoX3DhInitiatorAgreementRequest(
        XmppAddress.Parse("alice@example.org"),
        aliceIdentity,
        aliceEphemeral,
        XmppAddress.Parse("bob@example.org"),
        bobBundle,
        RemoteOneTimePreKeyId: 7001));

    var bobAgreement = XmppOmemoX3DhAgreement.ResponderAgree(new XmppOmemoX3DhResponderAgreementRequest(
        XmppAddress.Parse("bob@example.org"),
        bobIdentity,
        bobSignedPreKey,
        XmppAddress.Parse("alice@example.org"),
        aliceIdentity.PublicKey,
        aliceEphemeral.PublicKey,
        bobOneTimePreKey,
        OneTimePreKeyId: 7001));

    Equal((uint)7001, aliceAgreement.OneTimePreKeyId!.Value);
    Equal((uint)7001, bobAgreement.OneTimePreKeyId!.Value);
    Equal(4, aliceAgreement.DhPlan.Count);
    Equal("DH4", aliceAgreement.DhPlan[3].Name);
    Equal(Convert.ToBase64String(aliceAgreement.SharedSecret), Convert.ToBase64String(bobAgreement.SharedSecret));
    Equal(Convert.ToBase64String(aliceAgreement.AssociatedData), Convert.ToBase64String(bobAgreement.AssociatedData));

    var noPrekey = Throws<InvalidOperationException>(() => XmppOmemoX3DhAgreement.InitiatorAgree(new XmppOmemoX3DhInitiatorAgreementRequest(
        XmppAddress.Parse("alice@example.org"), aliceIdentity, aliceEphemeral,
        XmppAddress.Parse("bob@example.org"), bobBundle with { PreKeys = [] })));
    True(noPrekey.Message.Contains("one-time pre-key", StringComparison.Ordinal));
    Throws<InvalidOperationException>(() => XmppOmemoX3DhAgreement.ResponderAgree(new XmppOmemoX3DhResponderAgreementRequest(
        XmppAddress.Parse("bob@example.org"), bobIdentity, bobSignedPreKey,
        XmppAddress.Parse("alice@example.org"), aliceIdentity.PublicKey, aliceEphemeral.PublicKey)));
    Equal(64, aliceAgreement.AssociatedData.Length);

    var mismatch = Throws<InvalidOperationException>(() =>
        XmppOmemoX3DhAgreement.ResponderAgree(new XmppOmemoX3DhResponderAgreementRequest(
            XmppAddress.Parse("bob@example.org"),
            bobIdentity,
            bobSignedPreKey,
            XmppAddress.Parse("alice@example.org"),
            aliceIdentity.PublicKey,
            aliceEphemeral.PublicKey,
            bobOneTimePreKey,
            OneTimePreKeyId: 7002)));
    True(mismatch.Message.Contains("one-time pre-key id", StringComparison.Ordinal));
}

static void XmppOmemoX3DhGatesSignedPreKeyVerification()
{
    var aliceIdentity = XmppOmemoX3DhAgreement.GenerateIdentityKeyPair();
    var aliceEphemeral = XmppOmemoX3DhAgreement.GenerateEphemeralKeyPair();
    var bobIdentity = XmppOmemoX3DhAgreement.GenerateIdentityKeyPair();
    var bobSignedPreKey = XmppOmemoX3DhAgreement.GenerateSignedPreKeyPair();
    var bobOneTimePreKey = XmppOmemoX3DhAgreement.GenerateOneTimePreKeyPair(7001);
    var signature = Convert.ToBase64String([8, 7, 6, 5]);

    var bobBundle = new XmppOmemoBundle(
        bobSignedPreKey.PublicKey,
        SignedPreKeyId: 77,
        signature,
        bobIdentity.PublicKey,
        [new XmppOmemoPreKey(7001, bobOneTimePreKey.PublicKey)]);

    var unavailable = Throws<InvalidOperationException>(() =>
        XmppOmemoX3DhAgreement.InitiatorAgree(new XmppOmemoX3DhInitiatorAgreementRequest(
            XmppAddress.Parse("alice@example.org"),
            aliceIdentity,
            aliceEphemeral,
            XmppAddress.Parse("bob@example.org"),
            bobBundle,
            RemoteOneTimePreKeyId: 7001,
            RequireSignedPreKeyVerification: true)));
    True(unavailable.Message.Contains("signed pre-key verification failed", StringComparison.Ordinal));

    var rejectingVerifier = new RecordingSignedPreKeyVerifier(isValid: false);
    var rejected = Throws<InvalidOperationException>(() =>
        XmppOmemoX3DhAgreement.InitiatorAgree(new XmppOmemoX3DhInitiatorAgreementRequest(
            XmppAddress.Parse("alice@example.org"),
            aliceIdentity,
            aliceEphemeral,
            XmppAddress.Parse("bob@example.org"),
            bobBundle,
            RemoteOneTimePreKeyId: 7001,
            RequireSignedPreKeyVerification: true,
            SignedPreKeyVerifier: rejectingVerifier)));
    True(rejected.Message.Contains("test signature rejected", StringComparison.Ordinal));
    Equal("bob@example.org", rejectingVerifier.LastRequest!.Owner.Bare);

    var acceptingVerifier = new RecordingSignedPreKeyVerifier(isValid: true);
    var agreement = XmppOmemoX3DhAgreement.InitiatorAgree(new XmppOmemoX3DhInitiatorAgreementRequest(
        XmppAddress.Parse("alice@example.org"),
        aliceIdentity,
        aliceEphemeral,
        XmppAddress.Parse("bob@example.org"),
        bobBundle,
        RemoteOneTimePreKeyId: 7001,
        RequireSignedPreKeyVerification: true,
        SignedPreKeyVerifier: acceptingVerifier));

    True(agreement.SignedPreKeyVerification is not null);
    True(agreement.SignedPreKeyVerification!.IsVerified);
    Equal("recording-signed-pre-key", agreement.SignedPreKeyVerification.VerifierName);
    Equal("bob@example.org", acceptingVerifier.LastRequest!.Owner.Bare);
    Equal(bobIdentity.PublicKey, acceptingVerifier.LastRequest.IdentityKey);
    Equal((uint)77, acceptingVerifier.LastRequest.SignedPreKeyId);
    Equal(bobSignedPreKey.PublicKey, acceptingVerifier.LastRequest.SignedPreKeyPublic);
    Equal(signature, acceptingVerifier.LastRequest.SignedPreKeySignature);
}

static void XmppOmemoDoubleRatchetEncryptsBidirectionalMessages()
{
    var sharedSecret = Enumerable.Range(0, XmppOmemoDoubleRatchet.RootKeySize)
        .Select(value => (byte)(value + 1))
        .ToArray();
    var bobRatchetKeyPair = XmppOmemoX3DhAgreement.GenerateSignedPreKeyPair();
    var alice = XmppOmemoDoubleRatchet.CreateInitiatorState(sharedSecret, bobRatchetKeyPair.PublicKey);
    var bob = XmppOmemoDoubleRatchet.CreateResponderState(sharedSecret, bobRatchetKeyPair);
    var associatedData = Encoding.UTF8.GetBytes("alice@example.org\nbob@example.org");

    var aliceFirst = XmppOmemoDoubleRatchet.Encrypt(
        alice,
        Encoding.UTF8.GetBytes("Hallo Bob"),
        associatedData);
    alice = aliceFirst.State;
    Equal((uint)1, alice.SendingMessageNumber);

    var keyTransport = XmppOmemoDoubleRatchet.CreateKeyTransport(
        42,
        aliceFirst.Message,
        isPreKey: false,
        XmppAddress.Parse("bob@example.org"));
    False(keyTransport.IsPreKey);
    True(XmppOmemoDoubleRatchet.TryParseKeyTransport(keyTransport, out var parsedTransportMessage));
    Equal(aliceFirst.Message.Header.RatchetPublicKey, parsedTransportMessage!.Header.RatchetPublicKey);
    Equal(aliceFirst.Message.CipherText, parsedTransportMessage.CipherText);

    var bobFirst = XmppOmemoDoubleRatchet.Decrypt(bob, parsedTransportMessage, associatedData);
    bob = bobFirst.State;
    Equal("Hallo Bob", Encoding.UTF8.GetString(bobFirst.Plaintext));
    True(!string.IsNullOrWhiteSpace(bob.SendingChainKey));
    Equal((uint)1, bob.ReceivingMessageNumber);

    var bobReply = XmppOmemoDoubleRatchet.Encrypt(
        bob,
        Encoding.UTF8.GetBytes("Hallo Alice"),
        associatedData);
    bob = bobReply.State;

    var aliceReply = XmppOmemoDoubleRatchet.Decrypt(alice, bobReply.Message, associatedData);
    alice = aliceReply.State;
    Equal("Hallo Alice", Encoding.UTF8.GetString(aliceReply.Plaintext));
    Equal((uint)1, alice.ReceivingMessageNumber);

    var aliceSecond = XmppOmemoDoubleRatchet.Encrypt(
        alice,
        Encoding.UTF8.GetBytes("Tweede bericht"),
        associatedData);
    var bobSecond = XmppOmemoDoubleRatchet.Decrypt(bob, aliceSecond.Message, associatedData);
    Equal("Tweede bericht", Encoding.UTF8.GetString(bobSecond.Plaintext));
}

static void XmppOmemoDoubleRatchetHandlesSkippedMessageKeys()
{
    var sharedSecret = Enumerable.Range(0, XmppOmemoDoubleRatchet.RootKeySize)
        .Select(value => (byte)(0x80 + value))
        .ToArray();
    var bobRatchetKeyPair = XmppOmemoX3DhAgreement.GenerateSignedPreKeyPair();
    var alice = XmppOmemoDoubleRatchet.CreateInitiatorState(sharedSecret, bobRatchetKeyPair.PublicKey);
    var bob = XmppOmemoDoubleRatchet.CreateResponderState(sharedSecret, bobRatchetKeyPair);
    var associatedData = Encoding.UTF8.GetBytes("skipped-message-test");

    var first = XmppOmemoDoubleRatchet.Encrypt(alice, Encoding.UTF8.GetBytes("een"), associatedData);
    alice = first.State;
    var second = XmppOmemoDoubleRatchet.Encrypt(alice, Encoding.UTF8.GetBytes("twee"), associatedData);
    alice = second.State;
    var third = XmppOmemoDoubleRatchet.Encrypt(alice, Encoding.UTF8.GetBytes("drie"), associatedData);

    var thirdResult = XmppOmemoDoubleRatchet.Decrypt(bob, third.Message, associatedData);
    bob = thirdResult.State;
    Equal("drie", Encoding.UTF8.GetString(thirdResult.Plaintext));
    Equal(2, bob.SkippedMessageKeys.Count);

    var firstResult = XmppOmemoDoubleRatchet.Decrypt(bob, first.Message, associatedData);
    bob = firstResult.State;
    Equal("een", Encoding.UTF8.GetString(firstResult.Plaintext));
    Equal(1, bob.SkippedMessageKeys.Count);

    var secondResult = XmppOmemoDoubleRatchet.Decrypt(bob, second.Message, associatedData);
    bob = secondResult.State;
    Equal("twee", Encoding.UTF8.GetString(secondResult.Plaintext));
    Equal(0, bob.SkippedMessageKeys.Count);
}

static void XmppOmemoDoubleRatchetExportsOpaqueSessionState()
{
    var sharedSecret = Enumerable.Range(0, XmppOmemoDoubleRatchet.RootKeySize)
        .Select(value => (byte)(0x40 + value))
        .ToArray();
    var bobRatchetKeyPair = XmppOmemoX3DhAgreement.GenerateSignedPreKeyPair();
    var alice = XmppOmemoDoubleRatchet.CreateInitiatorState(sharedSecret, bobRatchetKeyPair.PublicKey);
    var bob = XmppOmemoDoubleRatchet.CreateResponderState(sharedSecret, bobRatchetKeyPair);

    var first = XmppOmemoDoubleRatchet.Encrypt(alice, Encoding.UTF8.GetBytes("state"), Encoding.UTF8.GetBytes("ad"));
    alice = XmppOmemoDoubleRatchet.ImportState(XmppOmemoDoubleRatchet.ExportState(first.State));
    bob = XmppOmemoDoubleRatchet.ImportState(XmppOmemoDoubleRatchet.ExportState(bob));

    var decrypted = XmppOmemoDoubleRatchet.Decrypt(bob, first.Message, Encoding.UTF8.GetBytes("ad"));
    Equal("state", Encoding.UTF8.GetString(decrypted.Plaintext));

    var storedSession = new XmppOmemoStoredSession(
        new XmppOmemoSessionKey(
            XmppAddress.Parse("alice@example.org"),
            1,
            XmppAddress.Parse("bob@example.org"),
            2),
        "fingerprint",
        XmppOmemoDoubleRatchet.ExportState(alice),
        DateTimeOffset.UtcNow);
    var store = new XmppOmemoInMemorySessionStore();
    store.SaveAsync(storedSession).GetAwaiter().GetResult();
    var loaded = store.LoadAsync(storedSession.Key).GetAwaiter().GetResult();
    True(loaded is not null);
    var restoredAlice = XmppOmemoDoubleRatchet.ImportState(loaded!.OpaqueState);
    Equal(alice.LocalRatchetKeyPair.PublicKey, restoredAlice.LocalRatchetKeyPair.PublicKey);
}

static XmppOmemoSessionSetupRequest CreateOmemoSessionSetupRequest()
{
    return new XmppOmemoSessionSetupRequest(
        XmppAddress.Parse("edward@example.org"),
        123,
        XmppAddress.Parse("anna@example.org"),
        456,
        new XmppOmemoBundle(
            SignedPreKeyPublic: "AQIDBA==",
            SignedPreKeyId: 77,
            SignedPreKeySignature: "BQYHCA==",
            IdentityKey: "CQoLDA==",
            PreKeys: [new XmppOmemoPreKey(10, "DQ4PEA==")]),
        XmppOmemoTrustState.Trusted);
}


// ===== Assert-helpers =====
static void Equal<T>(T expected, T actual)
{
    if (!EqualityComparer<T>.Default.Equals(expected, actual))
    {
        throw new InvalidOperationException($"Expected '{expected}', got '{actual}'.");
    }
}

static void True(bool value)
{
    if (!value)
    {
        throw new InvalidOperationException("Expected true.");
    }
}

static void False(bool value)
{
    if (value)
    {
        throw new InvalidOperationException("Expected false.");
    }
}

static T Throws<T>(Action action)
    where T : Exception
{
    try
    {
        action();
    }
    catch (T ex)
    {
        return ex;
    }

    throw new InvalidOperationException($"Expected exception {typeof(T).Name}.");
}

// ===== Test-dubbels (fakes/recorders) =====
sealed class FakeProductionOmemoBackend : IXmppOmemoSessionBackend
{
    public string Name => "test-production-shape";

    public bool IsProductionReady => true;

    public XmppOmemoBackendCapability Capabilities =>
        XmppOmemoBackendCapability.X3Dh
        | XmppOmemoBackendCapability.DoubleRatchet
        | XmppOmemoBackendCapability.PersistentSessionStore
        | XmppOmemoBackendCapability.SignedPreKeyVerification
        | XmppOmemoBackendCapability.OneTimePreKeyConsumption;

    public Task<XmppOmemoSessionSetupResult> EnsureSessionAsync(
        XmppOmemoSessionSetupRequest request,
        CancellationToken cancellationToken = default)
    {
        _ = cancellationToken;
        if (request.TrustState != XmppOmemoTrustState.Trusted)
        {
            throw new InvalidOperationException("The remote OMEMO identity is not trusted.");
        }

        return Task.FromResult(new XmppOmemoSessionSetupResult(
            request.RemoteAccount,
            request.RemoteDeviceId,
            XmppOmemoTrust.ComputeFingerprintFromBase64(request.RemoteBundle.IdentityKey),
            UsedPreKey: true));
    }

    public Task<XmppOmemoRatchetEncryptResult> EncryptPayloadSecretAsync(
        XmppOmemoRatchetEncryptRequest request,
        CancellationToken cancellationToken = default)
    {
        _ = cancellationToken;
        return Task.FromResult(new XmppOmemoRatchetEncryptResult(
            new XmppOmemoKeyTransport(
                request.RemoteDeviceId,
                Convert.ToBase64String(request.PayloadSecret),
                IsPreKey: true,
                request.RemoteAccount)));
    }

    public Task<XmppOmemoRatchetDecryptResult> DecryptPayloadSecretAsync(
        XmppOmemoRatchetDecryptRequest request,
        CancellationToken cancellationToken = default)
    {
        _ = cancellationToken;
        return Task.FromResult(new XmppOmemoRatchetDecryptResult(
            Convert.FromBase64String(request.KeyTransport.CipherText)));
    }
}

sealed class RecordingSignedPreKeyVerifier : IXmppOmemoSignedPreKeyVerifier
{
    private readonly bool _isValid;

    public RecordingSignedPreKeyVerifier(bool isValid)
    {
        _isValid = isValid;
    }

    public string Name => "recording-signed-pre-key";

    public bool IsAudited => true;

    public XmppOmemoSignedPreKeyVerificationRequest? LastRequest { get; private set; }

    public XmppOmemoSignedPreKeyVerification Verify(XmppOmemoSignedPreKeyVerificationRequest request)
    {
        LastRequest = request;
        return _isValid
            ? XmppOmemoSignedPreKeyVerification.Verified(Name)
            : XmppOmemoSignedPreKeyVerification.Failed("test signature rejected", Name);
    }
}

sealed class RecordingSecretCommandRunner : IXmppOmemoSecretCommandRunner
{
    private readonly bool _isAvailable;

    public RecordingSecretCommandRunner(bool isAvailable = true)
    {
        _isAvailable = isAvailable;
    }

    public List<SecretCommandCall> Calls { get; } = [];

    public XmppOmemoSecretCommandResult NextResult { get; set; } =
        new(0, string.Empty, string.Empty);

    public bool IsCommandAvailable(string fileName)
    {
        if (!string.Equals("secret-tool", fileName, StringComparison.Ordinal))
        {
            throw new InvalidOperationException("Unexpected command lookup: " + fileName);
        }

        return _isAvailable;
    }

    public Task<XmppOmemoSecretCommandResult> RunAsync(
        string fileName,
        IReadOnlyList<string> arguments,
        string? standardInput = null,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Calls.Add(new SecretCommandCall(fileName, arguments.ToArray(), standardInput));
        return Task.FromResult(NextResult);
    }
}

sealed record SecretCommandCall(
    string FileName,
    IReadOnlyList<string> Arguments,
    string? StandardInput);
