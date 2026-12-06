using System.Security.Cryptography;
using System.Text;
using System.Xml;
using System.Xml.Linq;

namespace Tiedragon.XmppMessenger.Core.Xmpp;

// Direct-message SCE boundary shared by the client and interoperability driver.
// Only authenticated envelope content is returned; outer plaintext is ignored.
public sealed class XmppOmemoMessageProtector(IXmppOmemoSessionBackend backend)
{
    public const string SceNamespace = "urn:xmpp:sce:1";
    public const int MaxEnvelopeBytes = 1024 * 1024;
    public async Task<XElement> EncryptAsync(XmppAddress local, uint localDeviceId, XmppAddress to,
        uint remoteDeviceId, IEnumerable<XElement> content, CancellationToken ct = default)
    {
        XNamespace sce = SceNamespace;
        var envelope = new XElement(sce + "envelope", new XElement(sce + "content", content.Select(e => new XElement(e))),
            new XElement(sce + "from", new XAttribute("jid", local.Bare)),
            new XElement(sce + "to", new XAttribute("jid", to.Bare)));
        var padding = new XElement(sce + "rpad"); envelope.Add(padding);
        var missing = Math.Max(0, 256 - Encoding.UTF8.GetByteCount(envelope.ToString(SaveOptions.DisableFormatting)));
        padding.Value = Convert.ToHexString(RandomNumberGenerator.GetBytes((missing + 1) / 2 + RandomNumberGenerator.GetInt32(101)));
        var serialized = envelope.ToString(SaveOptions.DisableFormatting);
        if (Encoding.UTF8.GetByteCount(serialized) > MaxEnvelopeBytes) throw new ArgumentException("Oversized SCE envelope.");
        var payload = XmppOmemoPayloadCrypto.EncryptString(serialized);
        var secret = Convert.FromBase64String(payload.PayloadSecret);
        try {
            var encrypted = await backend.EncryptPayloadSecretAsync(new(local, localDeviceId, to, remoteDeviceId, secret), ct);
            return XmppOmemo.CreateEncryptedMessage(to, localDeviceId, [encrypted.KeyTransport], payload.Payload, Guid.NewGuid().ToString("N"));
        } finally { CryptographicOperations.ZeroMemory(secret); }
    }

    public async Task<IReadOnlyList<XElement>> DecryptAsync(XmppAddress local, uint localDeviceId, XElement stanza,
        CancellationToken ct = default)
    {
        if ((string?)stanza.Attribute("type") != "chat"
            || stanza.Elements(XName.Get("encrypted", XmppOmemo.NamespaceName)).Count() != 1)
            throw new FormatException("Expected one encrypted element in a direct chat message.");
        if (!XmppOmemo.TryParseEncryptedMessage(stanza, out var encrypted) || encrypted!.From is null)
            throw new FormatException("Missing OMEMO sender or encrypted element.");
        if (encrypted.Payload?.Length > ((MaxEnvelopeBytes + 32) / 3 + 1) * 4)
            throw new FormatException("Oversized encrypted SCE payload.");
        var keys = encrypted.Keys.Where(k => k.RecipientJid?.Bare == local.Bare && k.RecipientDeviceId == localDeviceId).ToArray();
        if (keys.Length != 1) throw new CryptographicException("Exactly one key for this device/account is required.");
        var decrypted = await backend.DecryptPayloadSecretAsync(new(local, localDeviceId, encrypted.From,
            encrypted.SenderDeviceId, keys[0]), ct);
        try {
            if (encrypted.Payload is null) {
                if (decrypted.PayloadSecret.Length != 32 || decrypted.PayloadSecret.Any(b => b != 0))
                    throw new CryptographicException("Invalid OMEMO heartbeat.");
                return [];
            }
            var bytes = XmppOmemoPayloadCrypto.Decrypt(Convert.FromBase64String(encrypted.Payload), decrypted.PayloadSecret);
            using var stream = new MemoryStream(bytes);
            using var reader = XmlReader.Create(stream, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null, MaxCharactersInDocument = 1024 * 1024 });
            var envelope = XElement.Load(reader, LoadOptions.PreserveWhitespace);
            XNamespace sce = SceNamespace;
            if (envelope.Name != sce + "envelope" || envelope.Elements(sce + "content").Count() != 1
                || envelope.Elements(sce + "rpad").Count() != 1 || envelope.Elements(sce + "from").Count() != 1
                || envelope.Elements(sce + "to").Count() > 1)
                throw new CryptographicException("Invalid SCE envelope.");
            if ((string?)envelope.Element(sce + "from")?.Attribute("jid") != encrypted.From.Bare
                || (envelope.Element(sce + "to") is { } to && (string?)to.Attribute("jid") != local.Bare))
                throw new CryptographicException("SCE sender/recipient mismatch.");
            var times = envelope.Elements(sce + "time").ToArray();
            if (times.Length > 1 || (times.Length == 1 && (!DateTimeOffset.TryParse((string?)times[0].Attribute("stamp"),
                    System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.RoundtripKind, out var sent)
                || Math.Abs((DateTimeOffset.UtcNow - sent).TotalMinutes) > 5)))
                throw new CryptographicException("Invalid or stale SCE time affix for a live message.");
            return envelope.Element(sce + "content")!.Elements().Select(e => new XElement(e)).ToArray();
        } finally { CryptographicOperations.ZeroMemory(decrypted.PayloadSecret); }
    }
}
