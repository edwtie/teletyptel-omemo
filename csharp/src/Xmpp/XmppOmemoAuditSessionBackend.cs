using System.Security.Cryptography;
using System.Text.Json;

namespace Tiedragon.XmppMessenger.Core.Xmpp;

// Functional session adapter for interoperability and external audit. Deliberately
// does not assert production approval; callers must retain the production guard.
public sealed class XmppOmemoAuditSessionBackend : IXmppOmemoSessionBackend
{
    private readonly XmppOmemoLocalDeviceStore devices;
    private readonly XmppOmemoTrustStore trust;
    private readonly IXmppOmemoSessionStore sessions;
    private readonly SemaphoreSlim mutex = new(1, 1);
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    public XmppOmemoAuditSessionBackend(XmppOmemoLocalDeviceStore devices, XmppOmemoTrustStore trust,
        IXmppOmemoSessionStore sessions) { this.devices = devices; this.trust = trust; this.sessions = sessions; }
    public string Name => "TeleTypTel-OMEMO2-audit-candidate";
    public bool IsProductionReady => false;
    public XmppOmemoBackendCapability Capabilities => XmppOmemoBackendCapability.X3Dh
        | XmppOmemoBackendCapability.DoubleRatchet | XmppOmemoBackendCapability.SignedPreKeyVerification
        | XmppOmemoBackendCapability.OneTimePreKeyConsumption;

    public async Task<XmppOmemoSessionSetupResult> EnsureSessionAsync(XmppOmemoSessionSetupRequest request,
        CancellationToken cancellationToken = default)
    {
        await mutex.WaitAsync(cancellationToken);
        try {
            var fingerprint = RequireTrust(request.RemoteAccount, request.RemoteDeviceId, request.RemoteBundle.IdentityKey);
            if (request.TrustState != XmppOmemoTrustState.Trusted) throw new CryptographicException("Explicit peer trust required.");
            var key = Key(request.LocalAccount, request.LocalDeviceId, request.RemoteAccount, request.RemoteDeviceId);
            var existing = await sessions.LoadAsync(key, cancellationToken);
            if (existing is not null) {
                if (existing.RemoteIdentityFingerprint != fingerprint) throw new CryptographicException("OMEMO identity changed.");
                return new(request.RemoteAccount, request.RemoteDeviceId, fingerprint, false);
            }
            var local = devices.GetDevice(request.LocalDeviceId);
            _ = local.ToBundle(); // Validate the local identity and signature.
            var ephemeral = XmppOmemoX3DhAgreement.GenerateEphemeralKeyPair();
            var agreement = XmppOmemoX3DhAgreement.InitiatorAgree(new(request.LocalAccount, local.IdentityKeyPair,
                ephemeral, request.RemoteAccount, request.RemoteBundle));
            try {
                var header = new XmppOmemoProtoKeyExchange(agreement.OneTimePreKeyId!.Value,
                    request.RemoteBundle.SignedPreKeyId, Convert.FromBase64String(local.IdentityKeyPair.PublicKey),
                    Convert.FromBase64String(ephemeral.PublicKey), []);
                var data = new SessionData(XmppOmemoDoubleRatchet.CreateInitiatorState(agreement.SharedSecret,
                    request.RemoteBundle.SignedPreKeyPublic), request.RemoteBundle.IdentityKey, null, header, agreement.AssociatedData);
                await Save(key, data, cancellationToken);
            } finally { CryptographicOperations.ZeroMemory(agreement.SharedSecret); }
            return new(request.RemoteAccount, request.RemoteDeviceId, fingerprint, true);
        } finally { mutex.Release(); }
    }

    public async Task<XmppOmemoRatchetEncryptResult> EncryptPayloadSecretAsync(XmppOmemoRatchetEncryptRequest request,
        CancellationToken cancellationToken = default)
    {
        await mutex.WaitAsync(cancellationToken);
        try {
            if (request.PayloadSecret.Length != 48 && !(request.PayloadSecret.Length == 32 && request.PayloadSecret.All(b => b == 0)))
                throw new CryptographicException("OMEMO key material must be 48 bytes, or a zero-filled protocol heartbeat.");
            var key = Key(request.LocalAccount, request.LocalDeviceId, request.RemoteAccount, request.RemoteDeviceId);
            var data = await Load(key, cancellationToken) ?? throw new InvalidOperationException("No OMEMO session.");
            RequireTrust(request.RemoteAccount, request.RemoteDeviceId, data.RemoteIdentity);
            var encrypted = XmppOmemoDoubleRatchet.Encrypt(data.Ratchet, request.PayloadSecret, data.AssociatedData);
            var transport = XmppOmemoDoubleRatchet.CreateKeyTransport(request.RemoteDeviceId, encrypted.Message,
                data.PendingKeyExchange is not null, request.RemoteAccount, data.PendingKeyExchange);
            await Save(key, data with { Ratchet = encrypted.State }, cancellationToken);
            return new(transport);
        } finally { mutex.Release(); }
    }

    public async Task<XmppOmemoRatchetDecryptResult> DecryptPayloadSecretAsync(XmppOmemoRatchetDecryptRequest request,
        CancellationToken cancellationToken = default)
    {
        await mutex.WaitAsync(cancellationToken);
        try {
            if (request.KeyTransport.RecipientDeviceId != request.LocalDeviceId
                || request.KeyTransport.RecipientJid?.Bare != request.LocalAccount.Bare)
                throw new CryptographicException("OMEMO key is not addressed to this device/account.");
            if (!XmppOmemoDoubleRatchet.TryParseKeyTransport(request.KeyTransport, out var message))
                throw new FormatException("Invalid OMEMO protobuf key transport.");
            var key = Key(request.LocalAccount, request.LocalDeviceId, request.RemoteAccount, request.RemoteDeviceId);
            var data = await Load(key, cancellationToken);
            uint? consumePreKey = null;
            if (request.KeyTransport.IsPreKey) {
                var header = XmppOmemoProtobuf.DecodeKeyExchange(Convert.FromBase64String(request.KeyTransport.CipherText));
                var identity = Convert.ToBase64String(header.IdentityKey);
                RequireTrust(request.RemoteAccount, request.RemoteDeviceId, identity);
                var ephemeral = Convert.ToBase64String(header.EphemeralKey);
                if (data is null || data.InboundEphemeral != ephemeral) {
                    var local = devices.GetDevice(request.LocalDeviceId);
                    _ = local.ToBundle();
                    if (header.SignedPreKeyId != local.SignedPreKeyId) throw new CryptographicException("Unknown signed pre-key id.");
                    var preKey = local.OneTimePreKeyPairs.SingleOrDefault(p => p.PreKeyId == header.PreKeyId)
                        ?? throw new CryptographicException("Unknown/consumed one-time pre-key.");
                    var agreement = XmppOmemoX3DhAgreement.ResponderAgree(new(request.LocalAccount, local.IdentityKeyPair,
                        local.SignedPreKeyPair, request.RemoteAccount, identity, ephemeral, preKey, header.PreKeyId));
                    try {
                        data = new(XmppOmemoDoubleRatchet.CreateResponderState(agreement.SharedSecret, local.SignedPreKeyPair),
                            identity, ephemeral, null, agreement.AssociatedData);
                    } finally { CryptographicOperations.ZeroMemory(agreement.SharedSecret); }
                    consumePreKey = header.PreKeyId;
                } else if (data.RemoteIdentity != identity) throw new CryptographicException("OMEMO identity changed.");
            }
            if (data is null) throw new CryptographicException("A new OMEMO session requires a key exchange.");
            RequireTrust(request.RemoteAccount, request.RemoteDeviceId, data.RemoteIdentity);
            // Decrypt clones state. Nothing is consumed or persisted on bad MAC,
            // malformed ciphertext, replay, or a failed trust decision.
            var decrypted = XmppOmemoDoubleRatchet.Decrypt(data.Ratchet, message!, data.AssociatedData);
            await Save(key, data with { Ratchet = decrypted.State, PendingKeyExchange = null }, cancellationToken);
            if (consumePreKey.HasValue) devices.ConsumeOneTimePreKey(request.LocalDeviceId, consumePreKey.Value);
            return new(decrypted.Plaintext);
        } finally { mutex.Release(); }
    }

    private string RequireTrust(XmppAddress peer, uint deviceId, string identity)
    {
        var fingerprint = XmppOmemoTrust.ComputeFingerprintFromBase64(identity);
        if (trust.GetTrust(peer, deviceId, fingerprint) != XmppOmemoTrustState.Trusted)
            throw new CryptographicException("OMEMO device identity is not explicitly trusted.");
        return fingerprint;
    }
    private static XmppOmemoSessionKey Key(XmppAddress local, uint lid, XmppAddress remote, uint rid)
    {
        if (lid == 0 || rid == 0 || lid > int.MaxValue || rid > int.MaxValue) throw new ArgumentOutOfRangeException(nameof(lid));
        return new(local, lid, remote, rid);
    }
    private async Task<SessionData?> Load(XmppOmemoSessionKey key, CancellationToken ct)
    {
        var stored = await sessions.LoadAsync(key, ct);
        if (stored is null) return null;
        return JsonSerializer.Deserialize<SessionData>(stored.OpaqueState, Json)
            ?? throw new FormatException("Invalid OMEMO session state.");
    }
    private ValueTask Save(XmppOmemoSessionKey key, SessionData data, CancellationToken ct) => sessions.SaveAsync(
        new(key, XmppOmemoTrust.ComputeFingerprintFromBase64(data.RemoteIdentity), JsonSerializer.SerializeToUtf8Bytes(data, Json), DateTimeOffset.UtcNow), ct);
    private sealed record SessionData(XmppOmemoDoubleRatchetState Ratchet, string RemoteIdentity,
        string? InboundEphemeral, XmppOmemoProtoKeyExchange? PendingKeyExchange, byte[] AssociatedData);
}
