using System.Text.Json;
using System.Xml.Linq;
using Tiedragon.XmppMessenger.Core.Xmpp;

// Test-only, line-delimited JSON control plane. No real accounts, private keys
// or session secrets are printed. The client supplies explicit test-only trust.
var json = new JsonSerializerOptions(JsonSerializerDefaults.Web);
var local = XmppAddress.Parse("tt@example.test/fixture");
var localId = 701u;
var devices = new XmppOmemoLocalDeviceStore();
var trust = new XmppOmemoTrustStore();
var store = new XmppOmemoInMemorySessionStore();
var backend = new XmppOmemoAuditSessionBackend(devices, trust, store);
var protector = new XmppOmemoMessageProtector(backend);
var peers = new Dictionary<string, XmppOmemoBundle>();
while (Console.ReadLine() is { } line) {
    try {
        using var request = JsonDocument.Parse(line);
        var r = request.RootElement;
        var op = r.GetProperty("op").GetString();
        object result;
        switch (op) {
            case "init":
                local = XmppAddress.Parse(r.GetProperty("jid").GetString()!);
                localId = r.TryGetProperty("deviceId", out var id) ? id.GetUInt32() : 701;
                devices = new(); trust = new(); store = new(); peers.Clear();
                devices.AddOrUpdate(XmppOmemoLocalDevice.Create(localId));
                backend = new(devices, trust, store); protector = new(backend);
                result = new { bundle = devices.GetDevice(localId).ToBundle().ToXml().ToString(SaveOptions.DisableFormatting), deviceId = localId };
                break;
            case "trust": {
                var peer = XmppAddress.Parse(r.GetProperty("jid").GetString()!);
                var device = r.GetProperty("deviceId").GetUInt32();
                if (!XmppOmemoBundle.TryParse(XElement.Parse(r.GetProperty("bundle").GetString()!), out var bundle))
                    throw new FormatException("Invalid peer bundle XML.");
                var verification = XmppOmemoEd25519SignedPreKeyVerifier.Instance.Verify(new(peer, bundle!.IdentityKey,
                    bundle.SignedPreKeyId, bundle.SignedPreKeyPublic, bundle.SignedPreKeySignature));
                if (!verification.IsVerified) throw new InvalidOperationException("Peer bundle signature failed.");
                peers[peer.Bare + "/" + device] = bundle;
                trust.SetTrust(peer, device, XmppOmemoTrust.ComputeFingerprintFromBase64(bundle.IdentityKey), XmppOmemoTrustState.Trusted);
                result = new { trusted = true }; break;
            }
            case "send": {
                var peer = XmppAddress.Parse(r.GetProperty("jid").GetString()!);
                var device = r.GetProperty("deviceId").GetUInt32();
                await backend.EnsureSessionAsync(new(local, localId, peer, device, peers[peer.Bare + "/" + device], XmppOmemoTrustState.Trusted));
                var content = XElement.Parse(r.GetProperty("content").GetString()!, LoadOptions.PreserveWhitespace);
                var message = await protector.EncryptAsync(local, localId, peer, device, [content]);
                message.SetAttributeValue("from", local.Full);
                result = new { xml = message.ToString(SaveOptions.DisableFormatting) }; break;
            }
            case "receive": {
                var message = XElement.Parse(r.GetProperty("xml").GetString()!, LoadOptions.PreserveWhitespace);
                var content = await protector.DecryptAsync(local, localId, message);
                result = new { content = content.Select(e => e.ToString(SaveOptions.DisableFormatting)).ToArray(),
                    prekeys = devices.GetDevice(localId).OneTimePreKeyPairs.Count }; break;
            }
            case "reload":
                backend = new(devices, trust, store); protector = new(backend);
                result = new { reloaded = true }; break;
            default: throw new ArgumentException("Unknown test command.");
        }
        Console.WriteLine(JsonSerializer.Serialize(new { ok = true, result }, json));
    } catch (Exception ex) { Console.WriteLine(JsonSerializer.Serialize(new { ok = false, error = ex.GetType().Name + ": " + ex.Message }, json)); }
}
